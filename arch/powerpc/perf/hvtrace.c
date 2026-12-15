// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hvtrace: PowerVM hypervisor hardware trace (H_HTM) as perf AUX data.
 *
 * The hypervisor keeps the trace of each target, a nest unit or a core, in a
 * region the partition cannot map. H_HTM copies it out one chunk at a time,
 * and only after tracing has stopped. A perf PMU writes AUX data only while
 * its event is enabled, so the PMU works in two parts:
 *
 *   perf_event_open(session event)      group leader, owns the AUX area
 *   perf_event_open(target event) x N   group members; CONFIGURE each
 *   enable the group                    START every target
 *   ... workload ...
 *   disable a target event              STOP that target
 *   (session event stays enabled)       DUMP each target into the AUX area,
 *                                       then DECONFIGURE it
 *   read the AUX area up to SESSION_END
 *   close all events
 *
 * The record format of the AUX area is in <asm/hvtrace.h>.
 *
 * All hcalls and all AUX copying are done by one work item, queued on the
 * CPU of the session event. The PMU callbacks only note what happened and
 * kick that work through an irq_work.
 *
 * Locking, outermost first:
 *
 *   hvt_mutex   the session pointer, and the session's phase, deadline,
 *               target table and drain state. Held by the work for a step,
 *               and by event_init() for a target.
 *   hvt_lock    hvt_ses (with hvt_mutex for writing), session::sink,
 *               session::nr_events and hvt_target::event. A spinlock, so
 *               it can be taken from event->destroy.
 *   aux_lock    session::sink_running, and every AUX transaction, against
 *               pmu::stop() of the session event.
 *
 * session::abort_req is set by the CPU hotplug callback under hvt_lock, which
 * it takes only to find the session, never hvt_mutex. The work reads it with
 * no lock.
 */
#define pr_fmt(fmt) "hvtrace: " fmt

#include <linux/bitfield.h>
#include <linux/bug.h>
#include <linux/capability.h>
#include <linux/cpuhotplug.h>
#include <linux/cpumask.h>
#include <linux/crc32.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/gfp.h>
#include <linux/irq_work.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include <asm/barrier.h>
#include <asm/firmware.h>
#include <asm/hvcall.h>
#include <asm/hvtrace.h>
#include <asm/kvm_guest.h>
#include <asm/plpar_wrappers.h>

#define HVT_MAX_TARGETS		256
#define HVT_SLICE		SZ_256K	/* most that one AUX transaction copies */
#define HVT_POLL_MS		20	/* how often target events are looked at */
#define HVT_BUSY_MAX_MS		30000	/* give up on an hcall busy this long */
#define HVT_BUSY_STEP_MS	20	/* look at abort_req this often meanwhile */
#define HVT_MIN_AUX_PAGES	4

#define HVT_CFG_TYPE		GENMASK_ULL(7, 0)
#define HVT_CFG_NODE		GENMASK_ULL(23, 8)
#define HVT_CFG_CHIP		GENMASK_ULL(39, 24)
#define HVT_CFG_CORE		GENMASK_ULL(55, 40)
#define HVT_CFG_MASK		GENMASK_ULL(55, 0)

static unsigned int chunk_kb = 1024;
module_param(chunk_kb, uint, 0444);
MODULE_PARM_DESC(chunk_kb, "Largest dump call in KB; smaller if refused (default 1024)");

static unsigned int max_trace_mb = 16384;
module_param(max_trace_mb, uint, 0644);
MODULE_PARM_DESC(max_trace_mb,
		 "Fail a target whose dump goes past this, if its buffer size is not known (default 16384)");

struct hvt_session;

struct hvt_target {
	struct hvt_session	*ses;
	struct perf_event	*event;		/* NULL once destroyed; hvt_lock */
	u16			type, node, chip, core;
	bool			configured, started, stopped, complete;
	u32			status;		/* enum hvtrace_status of its END */
	long			rc;
	u64			offset;		/* bytes dumped so far */
	u64			hw_size;	/* its trace buffer; 0 if unknown */
	u32			records;
};

enum hvt_phase {
	HVT_OPEN,	/* session event open, targets being added */
	HVT_TRACING,	/* targets started */
	HVT_DRAIN,	/* every target stopped; dumping into the AUX area */
	HVT_DONE,	/* SESSION_END written, or the session was aborted */
};

static const char * const hvt_phase_name[] = {
	"open", "tracing", "drain", "done",
};

/* The AUX area as handed to setup_aux(). */
struct hvt_aux {
	void		**pages;
	int		nr_pages;
};

struct hvt_session {
	/* fixed once the session is published */
	int			cpu;
	u64			ses_id;
	u32			duration_ms;
	bool			nowrap;
	raw_spinlock_t		aux_lock;

	bool			abort_req;	/* CPU going away; set under hvt_lock */

	/* hvt_lock */
	struct perf_event	*sink;		/* the session event */
	int			nr_events;	/* events not yet destroyed */

	/* aux_lock */
	bool			sink_running;

	/* hvt_mutex */
	enum hvt_phase		phase;
	bool			aborted;
	bool			no_aux;		/* begin() found no AUX area */
	unsigned long		deadline;
	int			nr;
	struct hvt_target	t[HVT_MAX_TARGETS];

	/* the drain */
	void			*bounce;
	size_t			bounce_size, req;
	int			cur;		/* target being dumped */
	struct hvtrace_rec	rec;		/* the header to write next */
	bool			rec_pending;
	size_t			have, used;	/* payload in bounce; copied */
	bool			final;		/* rec is SESSION_END */
	u32			seq;
	u64			total;
};

static DEFINE_MUTEX(hvt_mutex);
static DEFINE_SPINLOCK(hvt_lock);
static struct hvt_session *hvt_ses;		/* at most one session */

static struct irq_work hvt_kick_work;
static struct delayed_work hvt_work;

/* The CPU named in cpumask. Events open there; it moves if that CPU leaves. */
static int hvt_carrier = -1;
static enum cpuhp_state hvt_hp_state;
static struct dentry *hvt_debugfs;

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

/* Sleep for ms, in short steps. Returns false if the session was aborted. */
static bool hvt_wait(struct hvt_session *ses, unsigned int ms, bool abortable)
{
	while (ms) {
		unsigned int step = min_t(unsigned int, ms, HVT_BUSY_STEP_MS);

		if (abortable && READ_ONCE(ses->abort_req))
			return false;
		msleep(step);
		ms -= step;
	}
	return true;
}

/*
 * One H_HTM operation on a target, tried again while the hypervisor says it
 * is busy, until HVT_BUSY_MAX_MS of real time have gone by. Every operation of
 * a session carries the same flags, as htmdump does. May sleep.
 *
 * The wait ends early once the session is aborted, except for STOP and
 * DECONFIGURE: a doomed session must still give its targets back.
 */
static long hvt_hcall(struct hvt_target *t, unsigned long op, unsigned long p1,
		      unsigned long p2, unsigned long p3)
{
	struct hvt_session *ses = t->ses;
	unsigned long flags = ses->nowrap ? H_HTM_FLAGS_NOWRAP : 0;
	unsigned long deadline = jiffies + msecs_to_jiffies(HVT_BUSY_MAX_MS);
	bool abortable = op != H_HTM_OP_STOP && op != H_HTM_OP_DECONFIGURE;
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
		if (!hvt_wait(ses, ms, abortable))
			return rc;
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
 * The size of the hardware trace buffer of a target: byte 1 of the page that
 * H_HTM STATUS returns is the power of two of it. 0 if that cannot be told.
 */
static u64 hvt_buf_size(struct hvt_target *t)
{
	u8 *buf = kzalloc(PAGE_SIZE, GFP_KERNEL);
	u64 size = 0;
	long rc;

	if (!buf)
		return 0;
	rc = hvt_hcall(t, H_HTM_OP_STATUS, virt_to_phys(buf), PAGE_SIZE, 0);
	if ((rc == H_SUCCESS || rc == H_PARTIAL) && buf[1] && buf[1] < 64)
		size = 1ULL << buf[1];
	kfree(buf);
	return size;
}

/* Did the hypervisor refuse the size of the dump call? The size is argument 5. */
static bool hvt_size_refused(long rc)
{
	return rc == H_PARAMETER || rc == H_P5;
}

/*
 * Dump the next chunk of a target into the bounce buffer. If the size is
 * refused, halve it, down to one page. The size is kept for the next call
 * only if the call worked.
 */
static long hvt_dump(struct hvt_session *ses, struct hvt_target *t, size_t *len)
{
	size_t req = ses->req;
	long rc;

	for (;;) {
		/* the hcall does not say how much it wrote: leave no stale bytes */
		memset(ses->bounce, 0, req);
		rc = hvt_hcall(t, H_HTM_OP_DUMP_DATA, virt_to_phys(ses->bounce),
			       req, t->offset);
		if (!hvt_size_refused(rc) || req <= PAGE_SIZE)
			break;
		req >>= 1;
	}
	if (rc == H_SUCCESS || rc == H_PARTIAL)
		ses->req = req;
	*len = req;
	return rc;
}

static u32 hvt_crc(const void *p, size_t len)
{
	return ~crc32c(~0U, p, len);
}

/* Start a record in ses->rec; the header is finished by hvt_rec_seal(). */
static void hvt_rec_begin(struct hvt_session *ses, u16 type, struct hvt_target *t)
{
	struct hvtrace_rec *r = &ses->rec;

	memset(r, 0, sizeof(*r));
	r->magic = HVTRACE_MAGIC;
	r->type = type;
	r->version = HVTRACE_VERSION;
	r->session = ses->ses_id;
	r->seq = ses->seq++;
	r->nr_targets = ses->nr;
	if (t) {
		r->index = t - ses->t;
		r->htm_type = t->type;
		r->nodeindex = t->node;
		r->nodalchipindex = t->chip;
		r->coreindexonchip = t->core;
	} else {
		r->index = ses->nr;
	}
	ses->have = 0;
	ses->used = 0;
}

static void hvt_rec_seal(struct hvt_session *ses)
{
	ses->rec.hdr_crc = hvt_crc(&ses->rec, offsetof(struct hvtrace_rec, hdr_crc));
	ses->rec_pending = true;
}

static void hvt_make_session_end(struct hvt_session *ses)
{
	u32 status = HVTRACE_ST_OK;
	int i;

	for (i = 0; i < ses->nr; i++)
		if (ses->t[i].status != HVTRACE_ST_OK)
			status = HVTRACE_ST_SOME_FAILED;
	hvt_rec_begin(ses, HVTRACE_REC_SESSION_END, NULL);
	ses->rec.total = ses->total;
	ses->rec.status = status;
	ses->rec.records = ses->seq - 1;	/* the records before it */
	hvt_rec_seal(ses);
	ses->final = true;
}

static void hvt_make_end(struct hvt_session *ses, struct hvt_target *t)
{
	hvt_rec_begin(ses, HVTRACE_REC_END, t);
	ses->rec.rc = t->rc;
	ses->rec.total = t->offset;
	ses->rec.status = t->status;
	ses->rec.records = t->records;
	hvt_rec_seal(ses);
}

/* Make the next record: a DATA chunk of the current target, its END, or SESSION_END. */
static void hvt_next_record(struct hvt_session *ses)
{
	struct hvt_target *t;
	size_t len;
	u64 limit;
	long rc;

	if (ses->cur == ses->nr) {
		hvt_make_session_end(ses);
		return;
	}

	t = &ses->t[ses->cur];
	if (t->status == HVTRACE_ST_OK && !t->complete) {
		/* no more than its buffer holds; else the module parameter */
		limit = t->hw_size ?: (u64)READ_ONCE(max_trace_mb) << 20;
		if (t->offset >= limit) {
			hvt_fail(t, HVTRACE_ST_DUMP_FAILED,
				 "dump (past the size limit)", H_PARTIAL);
		} else {
			rc = hvt_dump(ses, t, &len);
			if (rc == H_SUCCESS || rc == H_PARTIAL) {
				hvt_rec_begin(ses, HVTRACE_REC_DATA, t);
				ses->rec.offset = t->offset;
				ses->rec.len = len;
				ses->rec.payload_crc = hvt_crc(ses->bounce, len);
				hvt_rec_seal(ses);
				ses->have = len;
				t->offset += len;
				t->records++;
				ses->total += len;
				t->complete = rc == H_SUCCESS;
				return;
			}
			hvt_fail(t, HVTRACE_ST_DUMP_FAILED, "dump", rc);
		}
	}

	hvt_make_end(ses, t);
	hvt_deconfigure(t);	/* its data is out: free the region now */
	ses->cur++;
}

static void hvt_aux_copy(struct hvt_aux *aux, unsigned long pos, const void *src,
			 size_t len)
{
	/* the core only maps a power of two number of pages */
	unsigned long mask = ((unsigned long)aux->nr_pages << PAGE_SHIFT) - 1;
	size_t step;

	while (len) {
		pos &= mask;
		step = min_t(size_t, len, PAGE_SIZE - offset_in_page(pos));
		memcpy(aux->pages[pos >> PAGE_SHIFT] + offset_in_page(pos), src, step);
		pos += step;
		src += step;
		len -= step;
	}
}

/*
 * Copy the pending header, then up to one slice of payload, into the AUX area
 * as one transaction. Returns the bytes copied; 0 if the ring has no room, the
 * session event is not running, or this is not the session's CPU.
 *
 * The transaction runs under aux_lock with IRQs off, and sink_running is read
 * under the same lock before perf_aux_output_begin(). pmu::stop() of the
 * session event clears sink_running under that lock. So when stop() returns,
 * no transaction is open and none can be begun, and stop() was held up by at
 * most one slice. The dump hcall, which sleeps, is not in here.
 */
static size_t hvt_push(struct hvt_session *ses)
{
	struct perf_output_handle handle;
	struct hvt_aux *aux;
	unsigned long flags;
	size_t room = 0, n = 0, m;

	raw_spin_lock_irqsave(&ses->aux_lock, flags);
	if (!ses->sink_running || smp_processor_id() != ses->cpu)
		goto out;
	/* sink_running means the session event is added: ses->sink is valid */
	aux = perf_aux_output_begin(&handle, ses->sink);
	ses->no_aux = !aux;
	if (!aux)
		goto out;
	/*
	 * begin() disables the event if it finds no room at all. Write only
	 * while more than a page is free, and in units of one record, so that
	 * never happens.
	 */
	if (handle.size > PAGE_SIZE)
		room = round_down(handle.size - PAGE_SIZE, HVTRACE_REC_SIZE);
	if (ses->rec_pending && room >= HVTRACE_REC_SIZE) {
		hvt_aux_copy(aux, handle.head, &ses->rec, HVTRACE_REC_SIZE);
		ses->rec_pending = false;
		n = HVTRACE_REC_SIZE;
		room -= n;
	}
	if (!ses->rec_pending && ses->used < ses->have) {
		m = min3(ses->have - ses->used, (size_t)HVT_SLICE, room);
		hvt_aux_copy(aux, handle.head + n, ses->bounce + ses->used, m);
		ses->used += m;
		n += m;
	}
	/*
	 * perf_aux_output_end() makes the data visible to the reader, and
	 * leaves it to the driver to have the stores done first. The core's
	 * own barrier before the aux_head update would also order them, but
	 * that is a side effect of posting PERF_RECORD_AUX, so be explicit.
	 */
	smp_wmb();
	perf_aux_output_end(&handle, n);
out:
	raw_spin_unlock_irqrestore(&ses->aux_lock, flags);
	return n;
}

/*
 * Queue the work on the session's CPU. If that CPU is already offline, the work
 * runs elsewhere; hvt_push() then copies nothing, and abort_req ends the session.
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
	ses->aborted = true;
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
	if (ses->bounce)
		free_pages((unsigned long)ses->bounce, get_order(ses->bounce_size));
	kvfree(ses);
}

static void hvt_drain(struct hvt_session *ses)
{
	for (;;) {
		if (READ_ONCE(ses->abort_req)) {
			hvt_abort(ses, "the session's CPU is going offline");
			return;
		}
		if (hvt_sink_off(ses)) {
			hvt_abort(ses, "the session event was disabled before SESSION_END");
			return;
		}
		if (ses->rec_pending || ses->used < ses->have) {
			if (!hvt_push(ses)) {
				/*
				 * No room: perf reads the ring at the watermark.
				 * Not running, or no AUX area mapped: look now
				 * and then.
				 */
				hvt_queue(ses, hvt_sink_running(ses) && !ses->no_aux ?
					  msecs_to_jiffies(1) :
					  msecs_to_jiffies(HVT_POLL_MS));
				return;
			}
			continue;
		}
		if (ses->final) {
			ses->phase = HVT_DONE;
			pr_info("session done: %d targets, %llu bytes\n",
				ses->nr, ses->total);
			return;
		}
		hvt_next_record(ses);
		cond_resched();
	}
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

/* open -> tracing -> drain -> done; the session is freed once every event is closed */
static void hvt_step(struct hvt_session *ses)
{
	if (ses->phase != HVT_DONE && READ_ONCE(ses->abort_req))
		hvt_abort(ses, "the session's CPU is going offline");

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
		ses->phase = HVT_DRAIN;
		ses->cur = 0;
		ses->req = ses->bounce_size;
		fallthrough;
	case HVT_DRAIN:
		hvt_drain(ses);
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

static void *hvt_alloc_bounce(size_t *size)
{
	unsigned int order = get_order(max_t(size_t, (size_t)chunk_kb << 10, PAGE_SIZE));
	struct page *page;

	order = min_t(unsigned int, order, MAX_PAGE_ORDER);
	for (;;) {
		page = alloc_pages(GFP_KERNEL | __GFP_NOWARN | __GFP_NORETRY, order);
		if (page || !order)
			break;
		order--;
	}
	if (!page)
		return NULL;
	*size = PAGE_SIZE << order;
	return page_address(page);
}

static int hvt_session_init(struct perf_event *event)
{
	u64 cfg1 = event->attr.config1;
	struct hvt_session *ses;
	unsigned long flags;
	int err = -ENOMEM;

	if (event->group_leader != event)
		return -EINVAL;		/* the session event leads the group */
	if (event->attr.config & ~HVT_CFG_TYPE)
		return -EINVAL;
	if (cfg1 & ~(HVTRACE_CONFIG1_DURATION_MASK | HVTRACE_CONFIG1_NOWRAP))
		return -EINVAL;

	ses = kvzalloc_obj(*ses);
	if (!ses)
		return -ENOMEM;
	ses->bounce = hvt_alloc_bounce(&ses->bounce_size);
	if (!ses->bounce)
		goto err_free;

	raw_spin_lock_init(&ses->aux_lock);
	ses->cpu = event->cpu;
	ses->ses_id = get_random_u64();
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
	if (ses->bounce)
		free_pages((unsigned long)ses->bounce, get_order(ses->bounce_size));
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
	t->hw_size = hvt_buf_size(t);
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
 * For the session event, clearing sink_running under aux_lock is what makes
 * sure that no AUX transaction is open on return: it waits for the copy in
 * progress, if any, and hvt_push() will not begin another.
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

static void *hvt_setup_aux(struct perf_event *event, void **pages,
			   int nr_pages, bool overwrite)
{
	struct hvt_aux *aux;

	/* overwrite would lose records; a tiny ring never has a free page */
	if (overwrite || nr_pages < HVT_MIN_AUX_PAGES)
		return NULL;
	aux = kzalloc_obj(*aux, GFP_KERNEL);
	if (!aux)
		return NULL;
	aux->pages = pages;
	aux->nr_pages = nr_pages;
	return aux;
}

static void hvt_free_aux(void *aux)
{
	kfree(aux);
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
	.setup_aux	= hvt_setup_aux,
	.free_aux	= hvt_free_aux,
};

static const char * const hvt_status_name[] = {
	"ok", "dump failed", "not traced",
};

static int hvt_session_show(struct seq_file *m, void *v)
{
	struct hvt_session *ses;
	int i, ret;

	ret = mutex_lock_interruptible(&hvt_mutex);
	if (ret)
		return ret;
	ses = hvt_ses;
	if (!ses) {
		seq_puts(m, "phase idle\n");
		goto out;
	}
	seq_printf(m, "phase %s%s cpu %d targets %d bytes %llu\n",
		   hvt_phase_name[ses->phase], ses->aborted ? " (aborted)" : "",
		   ses->cpu, ses->nr, ses->total);
	for (i = 0; i < ses->nr; i++) {
		struct hvt_target *t = &ses->t[i];

		seq_printf(m, "%d type %u node %u chip %u core %u %s%s%s bytes %llu %s rc %ld\n",
			   i, t->type, t->node, t->chip, t->core,
			   t->configured ? "configured " : "",
			   t->started ? "started " : "",
			   t->stopped ? "stopped" : "",
			   t->offset, hvt_status_name[t->status], t->rc);
	}
out:
	mutex_unlock(&hvt_mutex);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(hvt_session);

/*
 * The CPU of a session is going away. Do not wait for the work, which may be
 * in the middle of a slow hcall: ask it to abort, run it on another CPU so
 * that it notices, and move the cpumask on.
 */
static int hvt_cpu_offline(unsigned int cpu)
{
	unsigned long flags;
	bool abort = false;
	int next;

	spin_lock_irqsave(&hvt_lock, flags);
	if (hvt_ses && hvt_ses->cpu == (int)cpu) {
		WRITE_ONCE(hvt_ses->abort_req, true);
		abort = true;
	}
	spin_unlock_irqrestore(&hvt_lock, flags);

	next = cpumask_any_but(cpu_online_mask, cpu);
	if (abort && next < nr_cpu_ids)
		mod_delayed_work_on(next, system_percpu_wq, &hvt_work, 0);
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

	BUILD_BUG_ON(sizeof(struct hvtrace_rec) != HVTRACE_REC_SIZE);
	BUILD_BUG_ON(offsetof(struct hvtrace_rec, hdr_crc) != HVTRACE_REC_SIZE - 4);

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
	hvt_debugfs = debugfs_create_dir("hvtrace", NULL);
	debugfs_create_file("session", 0400, hvt_debugfs, NULL, &hvt_session_fops);
	return 0;
}

static void __exit hvt_exit(void)
{
	debugfs_remove_recursive(hvt_debugfs);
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
