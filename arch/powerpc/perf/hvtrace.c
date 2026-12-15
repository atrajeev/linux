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
 *   perf_event_open(target event) x N   group members; CONFIGURE each
 *   enable the group                    START every target
 *   ... workload ...
 *   disable a target event              STOP that target
 *   close all events                    DECONFIGURE what is left
 *
 * The traces are not dumped yet: that comes with the AUX stream.
 *
 * All hcalls are done by one work item, queued on the CPU of the session
 * event. The PMU callbacks only note what happened and kick that work through
 * an irq_work.
 *
 * Locking, outermost first:
 *
 *   hvt_mutex   the session pointer, and the session's phase, deadline and
 *               target table. Held by the work for a step, and by
 *               event_init() for a target.
 *   hvt_lock    hvt_ses (with hvt_mutex for writing), session::sink,
 *               session::nr_events and hvt_target::event. A spinlock, so
 *               it can be taken from event->destroy.
 *   aux_lock    session::sink_running.
 */
#define pr_fmt(fmt) "hvtrace: " fmt

#include <linux/bitfield.h>
#include <linux/capability.h>
#include <linux/cpuhotplug.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/irq_work.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include <asm/firmware.h>
#include <asm/hvcall.h>
#include <asm/hvtrace.h>
#include <asm/kvm_guest.h>
#include <asm/plpar_wrappers.h>

#define HVT_MAX_TARGETS		256
#define HVT_POLL_MS		20	/* how often target events are looked at */
#define HVT_BUSY_MAX_MS		30000	/* give up on an hcall busy this long */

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
	bool			configured, started, stopped;
	u32			status;		/* enum hvtrace_status of its END */
	long			rc;
};

enum hvt_phase {
	HVT_OPEN,	/* session event open, targets being added */
	HVT_TRACING,	/* targets started */
	HVT_DONE,	/* the traces have ended, or the session was aborted */
};

struct hvt_session {
	/* fixed once the session is published */
	int			cpu;
	u32			duration_ms;
	bool			nowrap;
	raw_spinlock_t		aux_lock;

	/* hvt_lock */
	struct perf_event	*sink;		/* the session event */
	int			nr_events;	/* events not yet destroyed */

	/* aux_lock */
	bool			sink_running;

	/* hvt_mutex */
	enum hvt_phase		phase;
	unsigned long		deadline;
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

static int hvt_errno(long rc)
{
	switch (rc) {
	case H_SUCCESS:
		return 0;
	case H_BUSY:
	case H_STATE:
		return -EBUSY;
	case H_AUTHORITY:
		return -EPERM;
	case H_FUNCTION:
	case H_NOT_AVAILABLE:
		return -EOPNOTSUPP;
	case H_NO_MEM:
	case H_RESOURCE:
		return -ENOMEM;
	case H_PARAMETER:
	case H_P9 ... H_P2:	/* argument n of the hcall was refused */
		return -EINVAL;
	default:
		return H_IS_LONG_BUSY(rc) ? -EBUSY : -EIO;
	}
}

/*
 * One H_HTM operation on a target, tried again while the hypervisor says it
 * is busy, until HVT_BUSY_MAX_MS of real time have gone by. Every operation of
 * a session carries the same flags, as htmdump does. May sleep.
 */
static long hvt_hcall(struct hvt_target *t, unsigned long op, unsigned long p1,
		      unsigned long p2, unsigned long p3)
{
	struct hvt_session *ses = t->ses;
	unsigned long flags = ses->nowrap ? H_HTM_FLAGS_NOWRAP : 0;
	unsigned long deadline = jiffies + msecs_to_jiffies(HVT_BUSY_MAX_MS);
	unsigned int ms;
	long rc;

	for (;;) {
		rc = htm_hcall_wrapper(flags, t->node, t->chip, t->core, t->type,
				       op, p1, p2, p3);
		if (rc == H_BUSY)
			ms = 1;
		else if (H_IS_LONG_BUSY(rc))
			ms = get_longbusy_msecs(rc);
		else
			return rc;
		if (time_after_eq(jiffies, deadline))
			return rc;
		ms = min(ms, jiffies_to_msecs(deadline - jiffies));
		msleep(ms);
	}
}

static long hvt_configure(struct hvt_target *t)
{
	/*
	 * As htmdump: with no flags, mask and value 0 select the default
	 * mode; with flags set (nowrap), -1 does.
	 */
	unsigned long mode = t->ses->nowrap ? -1UL : 0;

	return hvt_hcall(t, H_HTM_OP_CONFIGURE, mode, mode, 0);
}

static void hvt_deconfigure(struct hvt_target *t)
{
	long rc;

	if (!t->configured)
		return;
	t->configured = false;
	rc = hvt_hcall(t, H_HTM_OP_DECONFIGURE, 0, 0, 0);
	if (rc != H_SUCCESS)
		pr_warn("target %u/%u/%u/%u: deconfigure failed, rc %ld\n",
			t->type, t->node, t->chip, t->core, rc);
}

/* Record the first failure of a target; later ones only reach the log. */
static void hvt_fail(struct hvt_target *t, u32 status, const char *op, long rc)
{
	if (t->status == HVTRACE_ST_OK) {
		t->status = status;
		t->rc = rc;
	}
	pr_err("target %u/%u/%u/%u: %s failed, rc %ld\n",
	       t->type, t->node, t->chip, t->core, op, rc);
}

static void hvt_stop_target(struct hvt_target *t)
{
	long rc;

	if (!t->started || t->stopped)
		return;
	t->stopped = true;
	rc = hvt_hcall(t, H_HTM_OP_STOP, 0, 0, 0);
	if (rc != H_SUCCESS)
		hvt_fail(t, HVTRACE_ST_NOT_TRACED, "stop", rc);
}

/*
 * Queue the work on the session's CPU. If that CPU is already offline, the work
 * runs elsewhere.
 */
static void hvt_queue_on(int cpu, unsigned long delay)
{
	mod_delayed_work_on(cpu_online(cpu) ? cpu : WORK_CPU_UNBOUND,
			    system_percpu_wq, &hvt_work, delay);
}

static void hvt_queue(struct hvt_session *ses, unsigned long delay)
{
	hvt_queue_on(ses->cpu, delay);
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

/* Disabled, gone, or unable to run: being scheduled out only makes it INACTIVE. */
static bool hvt_off(struct perf_event *event)
{
	return !event || READ_ONCE(event->state) < PERF_EVENT_STATE_INACTIVE;
}

static bool hvt_sink_off(struct hvt_session *ses)
{
	unsigned long flags;
	bool off;

	spin_lock_irqsave(&hvt_lock, flags);
	off = hvt_off(ses->sink);
	spin_unlock_irqrestore(&hvt_lock, flags);
	return off;
}

static bool hvt_sink_running(struct hvt_session *ses)
{
	unsigned long flags;
	bool running;

	raw_spin_lock_irqsave(&ses->aux_lock, flags);
	running = ses->sink_running;
	raw_spin_unlock_irqrestore(&ses->aux_lock, flags);
	return running;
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

static void hvt_start_all(struct hvt_session *ses)
{
	long rc;
	int i;

	for (i = 0; i < ses->nr; i++) {
		struct hvt_target *t = &ses->t[i];

		rc = hvt_hcall(t, H_HTM_OP_START, 0, 0, 0);
		if (rc == H_SUCCESS)
			t->started = true;
		else
			hvt_fail(t, HVTRACE_ST_NOT_TRACED, "start", rc);
	}
	ses->deadline = jiffies + msecs_to_jiffies(ses->duration_ms);
}

/* Stop each target whose event is off, or all of them; true once none is tracing. */
static bool hvt_stop_targets(struct hvt_session *ses, bool all)
{
	bool tracing = false;
	unsigned long flags;
	int i;

	for (i = 0; i < ses->nr; i++) {
		struct hvt_target *t = &ses->t[i];
		bool off;

		spin_lock_irqsave(&hvt_lock, flags);
		off = all || hvt_off(t->event);
		spin_unlock_irqrestore(&hvt_lock, flags);
		if (off)
			hvt_stop_target(t);
		else if (t->started && !t->stopped)
			tracing = true;
	}
	return !tracing;
}

static void hvt_abort(struct hvt_session *ses, const char *why)
{
	pr_warn("session aborted: %s; the trace is lost\n", why);
	hvt_stop_targets(ses, true);
	ses->phase = HVT_DONE;
}

/* With hvt_mutex held, and no event of the session left: give everything back. */
static void hvt_session_free(struct hvt_session *ses)
{
	unsigned long flags;
	int i;

	for (i = 0; i < ses->nr; i++) {
		hvt_stop_target(&ses->t[i]);
		hvt_deconfigure(&ses->t[i]);
	}
	spin_lock_irqsave(&hvt_lock, flags);
	hvt_ses = NULL;
	spin_unlock_irqrestore(&hvt_lock, flags);
	kvfree(ses);
}

static unsigned long hvt_poll_delay(struct hvt_session *ses)
{
	unsigned long poll = msecs_to_jiffies(HVT_POLL_MS);
	long left;

	if (!ses->duration_ms)
		return poll;
	left = (long)(ses->deadline - jiffies);
	return clamp_t(long, left, 1, poll);
}

/* open -> tracing -> done; the session is freed once every event is closed */
static void hvt_step(struct hvt_session *ses)
{
	switch (ses->phase) {
	case HVT_OPEN:
		if (hvt_all_gone(ses))
			break;
		if (!hvt_sink_running(ses))
			return;		/* pmu::start() kicks us */
		hvt_start_all(ses);
		ses->phase = HVT_TRACING;
		fallthrough;
	case HVT_TRACING:
		if (hvt_sink_off(ses)) {
			hvt_abort(ses, "the session event was disabled while tracing");
			break;
		}
		if (!hvt_stop_targets(ses, ses->duration_ms &&
				      time_after_eq(jiffies, ses->deadline))) {
			hvt_queue(ses, hvt_poll_delay(ses));
			return;
		}
		ses->phase = HVT_DONE;	/* the traces are not saved yet */
		break;
	case HVT_DONE:
		break;
	}
	if ((ses->phase == HVT_DONE || ses->phase == HVT_OPEN) && hvt_all_gone(ses))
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

	raw_spin_lock_init(&ses->aux_lock);
	ses->cpu = event->cpu;
	ses->duration_ms = cfg1 & HVTRACE_CONFIG1_DURATION_MASK;
	ses->nowrap = !!(cfg1 & HVTRACE_CONFIG1_NOWRAP);
	ses->phase = HVT_OPEN;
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
	long rc;

	if (event->group_leader == event ||
	    event->group_leader->pmu != event->pmu)
		return -EINVAL;		/* a target is a member of a session group */
	if (event->attr.config1)
		return -EINVAL;		/* duration_ms, nowrap: session event only */
	if (type == HVTRACE_TYPE_NEST && FIELD_GET(HVT_CFG_CORE, cfg))
		return -EINVAL;

	mutex_lock(&hvt_mutex);
	ses = hvt_ses;
	if (!ses || ses->phase != HVT_OPEN ||
	    event->group_leader != READ_ONCE(ses->sink)) {
		err = -EBUSY;		/* targets join before the group is enabled */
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
	rc = hvt_configure(t);
	if (rc != H_SUCCESS) {
		pr_debug("target %u/%u/%u/%u: configure failed, rc %ld\n",
			 t->type, t->node, t->chip, t->core, rc);
		err = hvt_errno(rc);
		goto out;
	}
	t->configured = true;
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
	unsigned long irqflags;

	event->hw.state = 0;
	if (hvt_is_session_event(event)) {
		struct hvt_session *ses = event->pmu_private;

		raw_spin_lock_irqsave(&ses->aux_lock, irqflags);
		ses->sink_running = true;
		raw_spin_unlock_irqrestore(&ses->aux_lock, irqflags);
	}
	hvt_kick();
}

/*
 * Only takes note: the trace goes on while an event is merely scheduled out.
 * For the session event, that is what sink_running records, under aux_lock.
 */
static void hvt_event_stop(struct perf_event *event, int flags)
{
	unsigned long irqflags;

	if (event->hw.state & PERF_HES_STOPPED)
		return;
	event->hw.state = PERF_HES_STOPPED | PERF_HES_UPTODATE;
	if (hvt_is_session_event(event)) {
		struct hvt_session *ses = event->pmu_private;

		raw_spin_lock_irqsave(&ses->aux_lock, irqflags);
		ses->sink_running = false;
		raw_spin_unlock_irqrestore(&ses->aux_lock, irqflags);
	}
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
