// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hvtrace: PowerVM hypervisor hardware trace (H_HTM) as perf AUX data.
 *
 * The hypervisor keeps the trace of each target, a nest unit or a core, in a
 * region the partition cannot map. H_HTM copies it out one chunk at a time,
 * and only after tracing has stopped. A perf PMU writes AUX data only while
 * its event is enabled, so the PMU works in two parts:
 *
 *   perf_event_open(session event)      group leader
 *   perf_event_open(target event) x N   group members
 *
 * This part only checks and records the events of a session, so that they can
 * be opened and closed. No hcall is made yet. The record format of the AUX
 * area is in <asm/hvtrace.h>.
 *
 * The PMU callbacks only note what happened and kick one work item through an
 * irq_work.
 *
 * Locking, outermost first:
 *
 *   hvt_mutex   the session pointer and the target table. Held by the work for
 *               a step, and by event_init() for a target.
 *   hvt_lock    hvt_ses (with hvt_mutex for writing), session::sink,
 *               session::nr_events and hvt_target::event. A spinlock, so
 *               it can be taken from event->destroy.
 */
#define pr_fmt(fmt) "hvtrace: " fmt

#include <linux/bitfield.h>
#include <linux/capability.h>
#include <linux/cpuhotplug.h>
#include <linux/cpumask.h>
#include <linux/device.h>
#include <linux/irq_work.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include <asm/firmware.h>
#include <asm/hvtrace.h>
#include <asm/kvm_guest.h>

#define HVT_MAX_TARGETS		256

#define HVT_CFG_TYPE		GENMASK_ULL(7, 0)
#define HVT_CFG_NODE		GENMASK_ULL(23, 8)
#define HVT_CFG_CHIP		GENMASK_ULL(39, 24)
#define HVT_CFG_CORE		GENMASK_ULL(55, 40)
#define HVT_CFG_MASK		GENMASK_ULL(55, 0)

struct hvt_session;

struct hvt_target {
	struct hvt_session	*ses;
	struct perf_event	*event;		/* NULL once destroyed; hvt_lock */
	u16			type, node, chip, core;
};

struct hvt_session {
	/* fixed once the session is published */
	int			cpu;

	/* hvt_lock */
	struct perf_event	*sink;		/* the session event */
	int			nr_events;	/* events not yet destroyed */

	/* hvt_mutex */
	int			nr;
	struct hvt_target	t[HVT_MAX_TARGETS];
};

static DEFINE_MUTEX(hvt_mutex);
static DEFINE_SPINLOCK(hvt_lock);
static struct hvt_session *hvt_ses;		/* at most one session */

static struct irq_work hvt_kick_work;
static struct delayed_work hvt_work;

/* The CPU named in cpumask. Events open there; it moves if that CPU leaves. */
static int hvt_carrier = -1;
static enum cpuhp_state hvt_hp_state;

static bool hvt_is_session_event(struct perf_event *event)
{
	return FIELD_GET(HVT_CFG_TYPE, event->attr.config) == HVTRACE_TYPE_SESSION;
}

/* Queue the work on the session's CPU, or on any CPU if that one is offline. */
static void hvt_queue_on(int cpu, unsigned long delay)
{
	mod_delayed_work_on(cpu_online(cpu) ? cpu : WORK_CPU_UNBOUND,
			    system_percpu_wq, &hvt_work, delay);
}

/* irq_work: may not sleep. */
static void hvt_kick_fn(struct irq_work *w)
{
	unsigned long flags;
	int cpu = -1;

	spin_lock_irqsave(&hvt_lock, flags);
	if (hvt_ses)
		cpu = hvt_ses->cpu;
	spin_unlock_irqrestore(&hvt_lock, flags);
	if (cpu >= 0)
		hvt_queue_on(cpu, 0);
}

/* From the PMU callbacks, event->destroy and CPU hotplug: never sleeps. */
static void hvt_kick(void)
{
	irq_work_queue(&hvt_kick_work);
}

static bool hvt_all_gone(struct hvt_session *ses)
{
	unsigned long flags;
	bool gone;

	spin_lock_irqsave(&hvt_lock, flags);
	gone = !ses->nr_events;
	spin_unlock_irqrestore(&hvt_lock, flags);
	return gone;
}

/* With hvt_mutex held, and no event of the session left. */
static void hvt_session_free(struct hvt_session *ses)
{
	unsigned long flags;

	spin_lock_irqsave(&hvt_lock, flags);
	hvt_ses = NULL;
	spin_unlock_irqrestore(&hvt_lock, flags);
	kvfree(ses);
}

/* A session is freed once every event of it is closed. */
static void hvt_step(struct hvt_session *ses)
{
	if (hvt_all_gone(ses))
		hvt_session_free(ses);
}

static void hvt_work_fn(struct work_struct *w)
{
	mutex_lock(&hvt_mutex);
	if (hvt_ses)
		hvt_step(hvt_ses);
	mutex_unlock(&hvt_mutex);
}

static void hvt_event_destroy(struct perf_event *event)
{
	struct hvt_session *ses;
	unsigned long flags;

	spin_lock_irqsave(&hvt_lock, flags);
	if (hvt_is_session_event(event)) {
		ses = event->pmu_private;
		ses->sink = NULL;
	} else {
		struct hvt_target *t = event->pmu_private;

		ses = t->ses;
		t->event = NULL;
	}
	ses->nr_events--;
	spin_unlock_irqrestore(&hvt_lock, flags);
	hvt_kick();
}

static int hvt_session_init(struct perf_event *event)
{
	u64 cfg1 = event->attr.config1;
	struct hvt_session *ses;
	unsigned long flags;
	int err;

	if (event->group_leader != event)
		return -EINVAL;		/* the session event leads the group */
	if (event->attr.config & ~HVT_CFG_TYPE)
		return -EINVAL;
	if (cfg1 & ~(HVTRACE_CONFIG1_DURATION_MASK | HVTRACE_CONFIG1_NOWRAP))
		return -EINVAL;

	ses = kvzalloc_obj(*ses);
	if (!ses)
		return -ENOMEM;

	ses->cpu = event->cpu;
	ses->sink = event;
	ses->nr_events = 1;

	mutex_lock(&hvt_mutex);
	if (hvt_ses && hvt_all_gone(hvt_ses))
		hvt_session_free(hvt_ses);	/* its work has not run yet */
	if (hvt_ses) {
		mutex_unlock(&hvt_mutex);
		err = -EBUSY;
		goto err_free;
	}
	spin_lock_irqsave(&hvt_lock, flags);
	hvt_ses = ses;
	spin_unlock_irqrestore(&hvt_lock, flags);
	event->pmu_private = ses;
	event->destroy = hvt_event_destroy;
	mutex_unlock(&hvt_mutex);
	return 0;

err_free:
	kvfree(ses);
	return err;
}

static int hvt_target_init(struct perf_event *event, u16 type)
{
	u64 cfg = event->attr.config;
	struct hvt_session *ses;
	struct hvt_target *t;
	unsigned long flags;
	int i, err = 0;

	if (event->group_leader == event ||
	    event->group_leader->pmu != event->pmu)
		return -EINVAL;		/* a target is a member of a session group */
	if (event->attr.config1)
		return -EINVAL;		/* duration_ms, nowrap: session event only */
	if (type == HVTRACE_TYPE_NEST && FIELD_GET(HVT_CFG_CORE, cfg))
		return -EINVAL;

	mutex_lock(&hvt_mutex);
	ses = hvt_ses;
	if (!ses || event->group_leader != READ_ONCE(ses->sink)) {
		err = -EBUSY;		/* not a member of the open session's group */
		goto out;
	}
	if (ses->nr == HVT_MAX_TARGETS) {
		err = -E2BIG;
		goto out;
	}
	t = &ses->t[ses->nr];
	memset(t, 0, sizeof(*t));
	t->ses = ses;
	t->type = type;
	t->node = FIELD_GET(HVT_CFG_NODE, cfg);
	t->chip = FIELD_GET(HVT_CFG_CHIP, cfg);
	t->core = FIELD_GET(HVT_CFG_CORE, cfg);
	for (i = 0; i < ses->nr; i++) {
		if (ses->t[i].type == t->type && ses->t[i].node == t->node &&
		    ses->t[i].chip == t->chip && ses->t[i].core == t->core) {
			err = -EEXIST;
			goto out;
		}
	}
	spin_lock_irqsave(&hvt_lock, flags);
	t->event = event;
	ses->nr_events++;
	spin_unlock_irqrestore(&hvt_lock, flags);
	ses->nr++;
	event->pmu_private = t;
	event->destroy = hvt_event_destroy;
out:
	mutex_unlock(&hvt_mutex);
	return err;
}

static int hvt_event_init(struct perf_event *event)
{
	u64 cfg = event->attr.config;
	u16 type = FIELD_GET(HVT_CFG_TYPE, cfg);

	if (event->attr.type != event->pmu->type)
		return -ENOENT;
	if (!perfmon_capable())
		return -EACCES;
	/* one CPU carries the session; no per-task use, no frequency mode */
	if (event->cpu < 0 || event->cpu != READ_ONCE(hvt_carrier))
		return -EINVAL;
	if (event->attr.freq || event->attr.inherit)
		return -EINVAL;
	if ((cfg & ~HVT_CFG_MASK) || event->attr.config2)
		return -EINVAL;

	switch (type) {
	case HVTRACE_TYPE_SESSION:
		return hvt_session_init(event);
	case HVTRACE_TYPE_NEST:
	case HVTRACE_TYPE_CORE:
		return hvt_target_init(event, type);
	default:
		return -EINVAL;
	}
}

static void hvt_event_start(struct perf_event *event, int flags)
{
	event->hw.state = 0;
	hvt_kick();
}

/* Only takes note: an event that is merely scheduled out is not disabled. */
static void hvt_event_stop(struct perf_event *event, int flags)
{
	if (event->hw.state & PERF_HES_STOPPED)
		return;
	event->hw.state = PERF_HES_STOPPED | PERF_HES_UPTODATE;
	hvt_kick();
}

static int hvt_event_add(struct perf_event *event, int flags)
{
	event->hw.state = PERF_HES_STOPPED | PERF_HES_UPTODATE;
	if (flags & PERF_EF_START)
		hvt_event_start(event, PERF_EF_RELOAD);
	return 0;
}

static void hvt_event_del(struct perf_event *event, int flags)
{
	hvt_event_stop(event, PERF_EF_UPDATE);
}

static void hvt_event_read(struct perf_event *event)
{
}

PMU_FORMAT_ATTR(htm_type, "config:0-7");
PMU_FORMAT_ATTR(nodeindex, "config:8-23");
PMU_FORMAT_ATTR(nodalchipindex, "config:24-39");
PMU_FORMAT_ATTR(coreindexonchip, "config:40-55");
PMU_FORMAT_ATTR(duration_ms, "config1:0-31");
PMU_FORMAT_ATTR(nowrap, "config1:32");

static struct attribute *hvt_format_attrs[] = {
	&format_attr_htm_type.attr,
	&format_attr_nodeindex.attr,
	&format_attr_nodalchipindex.attr,
	&format_attr_coreindexonchip.attr,
	&format_attr_duration_ms.attr,
	&format_attr_nowrap.attr,
	NULL,
};

static const struct attribute_group hvt_format_group = {
	.name = "format",
	.attrs = hvt_format_attrs,
};

static ssize_t cpumask_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	int cpu = READ_ONCE(hvt_carrier);

	return cpu < 0 ? sysfs_emit(buf, "\n") : sysfs_emit(buf, "%d\n", cpu);
}
static DEVICE_ATTR_RO(cpumask);

static struct attribute *hvt_attrs[] = {
	&dev_attr_cpumask.attr,
	NULL,
};

static const struct attribute_group hvt_attr_group = {
	.attrs = hvt_attrs,
};

static const struct attribute_group *hvt_attr_groups[] = {
	&hvt_format_group,
	&hvt_attr_group,
	NULL,
};

static struct pmu hvt_pmu = {
	.module		= THIS_MODULE,
	.task_ctx_nr	= perf_invalid_context,
	.attr_groups	= hvt_attr_groups,
	.capabilities	= PERF_PMU_CAP_NO_EXCLUDE,
	.event_init	= hvt_event_init,
	.add		= hvt_event_add,
	.del		= hvt_event_del,
	.start		= hvt_event_start,
	.stop		= hvt_event_stop,
	.read		= hvt_event_read,
};

/* The CPU named in cpumask is going away: name another one. */
static int hvt_cpu_offline(unsigned int cpu)
{
	int next = cpumask_any_but(cpu_online_mask, cpu);

	if (cpu == READ_ONCE(hvt_carrier))
		WRITE_ONCE(hvt_carrier, next < nr_cpu_ids ? next : -1);
	return 0;
}

static int hvt_cpu_online(unsigned int cpu)
{
	if (READ_ONCE(hvt_carrier) < 0)
		WRITE_ONCE(hvt_carrier, cpu);
	return 0;
}

static int __init hvt_init(void)
{
	int ret;

	if (!firmware_has_feature(FW_FEATURE_LPAR) || is_kvm_guest())
		return -ENODEV;

	init_irq_work(&hvt_kick_work, hvt_kick_fn);
	INIT_DELAYED_WORK(&hvt_work, hvt_work_fn);

	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "perf/powerpc/hvtrace:online",
				hvt_cpu_online, hvt_cpu_offline);
	if (ret < 0)
		return ret;
	hvt_hp_state = ret;

	ret = perf_pmu_register(&hvt_pmu, "hvtrace", -1);
	if (ret) {
		cpuhp_remove_state(hvt_hp_state);
		return ret;
	}
	return 0;
}

static void __exit hvt_exit(void)
{
	perf_pmu_unregister(&hvt_pmu);	/* every event holds the module: none is left */
	irq_work_sync(&hvt_kick_work);
	cancel_delayed_work_sync(&hvt_work);
	mutex_lock(&hvt_mutex);
	if (hvt_ses)
		hvt_session_free(hvt_ses);
	mutex_unlock(&hvt_mutex);
	cpuhp_remove_state(hvt_hp_state);
}

module_init(hvt_init);
module_exit(hvt_exit);
MODULE_DESCRIPTION("POWER hypervisor hardware trace (H_HTM) through perf");
MODULE_LICENSE("GPL");
