// SPDX-License-Identifier: GPL-2.0
/*
 * hvtrace: record the POWER hypervisor hardware trace (H_HTM).
 *
 * The user names the targets:
 *
 *   perf record -a -e hvtrace/htm_type=1,nodeindex=0,nodalchipindex=0/ \
 *                  -e hvtrace/htm_type=2,nodeindex=0,nodalchipindex=0,coreindexonchip=3/ \
 *                  -- workload
 *
 * and perf adds the session event, hvtrace/htm_type=0/, as their group leader
 * unless the user gave one (for duration_ms or nowrap). The session event owns
 * the AUX area. When perf is told to stop, it disables only the target events,
 * which ends the trace; the driver then dumps every target into the AUX area,
 * and perf keeps saving until the SESSION_END record has been written.
 */
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/zalloc.h>

#include "../../util/auxtrace.h"
#include "../../util/config.h"
#include "../../util/debug.h"
#include "../../util/evlist.h"
#include "../../util/evsel.h"
#include "../../util/hvtrace.h"
#include "../../util/hvtrace-stream.h"
#include "../../util/parse-events.h"
#include "../../util/pmu.h"
#include "../../util/pmus.h"
#include "../../util/record.h"
#include "../../util/session.h"
#include "../../util/target.h"
#include <internal/lib.h>	/* page_size */

#define HVTRACE_TYPE(evsel)	((evsel)->core.attr.config & 0xff)
#define HVTRACE_DEFAULT_AUX	(64UL << 20)
#define HVTRACE_DEFAULT_TIMEOUT	60	/* seconds without data while saving */

struct hvtrace_recording {
	struct auxtrace_record	itr;
	struct perf_pmu		*pmu;
	struct evlist		*evlist;
	struct evsel		*session;
	int			nr_targets;
	unsigned int		timeout;
	bool			stopping;
	bool			reported;
	time_t			heard;		/* last data saved, or the stop */
	struct hvtrace_stream	stream;
};

static bool is_hvtrace(struct hvtrace_recording *rec, struct evsel *evsel)
{
	return evsel->core.attr.type == rec->pmu->type;
}

static time_t hvtrace_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

static int hvtrace_config(const char *var, const char *value, void *data)
{
	struct hvtrace_recording *rec = data;

	if (!strcmp(var, "hvtrace.timeout"))
		rec->timeout = strtoul(value, NULL, 0);
	return 0;
}

/* Make the session event the group leader of the targets, first in the list. */
static int hvtrace_make_group(struct hvtrace_recording *rec, struct evlist *evlist)
{
	struct evsel *evsel, *session = NULL, **targets;
	int nr = 0, i, idx = 0;

	evlist__for_each_entry(evlist, evsel) {
		if (!is_hvtrace(rec, evsel))
			continue;
		if (HVTRACE_TYPE(evsel) != 0) {
			nr++;
			continue;
		}
		if (session) {
			pr_err("hvtrace: give at most one session event (htm_type=0)\n");
			return -EINVAL;
		}
		session = evsel;
	}
	if (!nr) {
		pr_err("hvtrace: no target event (htm_type=1 or 2)\n");
		return -EINVAL;
	}
	if (!session) {
		int err = parse_event(evlist, "hvtrace/htm_type=0/");

		if (err) {
			pr_err("hvtrace: cannot add the session event\n");
			return err;
		}
		session = evlist__last(evlist);
	}

	targets = calloc(nr, sizeof(*targets));
	if (!targets)
		return -ENOMEM;
	nr = 0;
	evlist__for_each_entry(evlist, evsel) {
		if (!is_hvtrace(rec, evsel) || evsel == session)
			continue;
		if (!evsel__is_group_leader(evsel) && evsel__leader(evsel) != session) {
			pr_err("hvtrace: %s is in a group of other events\n",
			       evsel__name(evsel));
			free(targets);
			return -EINVAL;
		}
		targets[nr++] = evsel;
	}
	if (!evsel__is_group_leader(session) || session->core.nr_members > 1 + nr) {
		pr_err("hvtrace: the session event cannot lead other events\n");
		free(targets);
		return -EINVAL;
	}

	/* the AUX area is mapped on the first event of the CPU */
	evlist__to_front(evlist, session);
	for (i = nr - 1; i >= 0; i--) {
		list_move(&targets[i]->core.node, &session->core.node);
		evsel__set_leader(targets[i], session);
	}
	session->core.nr_members = nr + 1;
	evlist__for_each_entry(evlist, evsel)
		evsel->core.idx = idx++;

	free(targets);
	rec->session = session;
	rec->nr_targets = nr;
	return 0;
}

static int hvtrace_recording_options(struct auxtrace_record *itr,
				     struct evlist *evlist,
				     struct record_opts *opts)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);
	struct evsel *evsel;
	int err;

	if (opts->auxtrace_snapshot_mode || opts->auxtrace_sample_mode) {
		pr_err("hvtrace: snapshot and sample modes are not supported\n");
		return -EINVAL;
	}
	if (opts->threads_spec) {
		pr_err("hvtrace: --threads is not supported\n");
		return -EINVAL;
	}
	if (!target__has_cpu(&opts->target)) {
		pr_err("hvtrace: record system-wide (-a)\n");
		return -EINVAL;
	}

	err = hvtrace_make_group(rec, evlist);
	if (err)
		return err;

	opts->full_auxtrace = true;
	if (!opts->auxtrace_mmap_pages)
		opts->auxtrace_mmap_pages = HVTRACE_DEFAULT_AUX / page_size;
	if (opts->auxtrace_mmap_pages < 4) {
		pr_err("hvtrace: the AUX area needs at least 4 pages\n");
		return -EINVAL;
	}

	evlist__for_each_entry(evlist, evsel) {
		if (!is_hvtrace(rec, evsel))
			continue;
		/* nothing is sampled; no frequency mode, whose ticks stop events */
		evsel->core.attr.freq = 0;
		evsel->core.attr.sample_period = 1;
		evsel->needs_auxtrace_mmap = evsel == rec->session;
	}
	/* never scheduled out by other events: the drain needs it running */
	rec->session->core.attr.pinned = 1;
	rec->session->core.attr.aux_watermark =
		(u64)opts->auxtrace_mmap_pages * page_size / 4;

	rec->evlist = evlist;
	rec->itr.evlist = evlist;
	return 0;
}

static size_t hvtrace_info_priv_size(struct auxtrace_record *itr __maybe_unused,
				     struct evlist *evlist __maybe_unused)
{
	return HVTRACE_AUXTRACE_PRIV_SIZE;
}

static int hvtrace_info_fill(struct auxtrace_record *itr,
			     struct perf_session *session __maybe_unused,
			     struct perf_record_auxtrace_info *info,
			     size_t priv_size)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);

	if (priv_size != HVTRACE_AUXTRACE_PRIV_SIZE)
		return -EINVAL;
	info->type = PERF_AUXTRACE_HVTRACE;
	info->priv[HVTRACE_INFO_PMU_TYPE] = rec->pmu->type;
	info->priv[HVTRACE_INFO_VERSION] = HVTRACE_VERSION;
	info->priv[HVTRACE_INFO_NR_TARGETS] = rec->nr_targets;
	return 0;
}

static void hvtrace_report(struct hvtrace_recording *rec)
{
	struct hvtrace_stream *s = &rec->stream;
	int i, failed = 0;

	if (rec->reported)
		return;
	rec->reported = true;
	for (i = 0; i < s->nr_targets; i++) {
		struct hvtrace_target_info *t = &s->targets[i];

		if (t->status == HVTRACE_ST_OK)
			continue;
		failed++;
		pr_warning("hvtrace: target %d (%s node %u chip %u core %u): %s, rc %" PRId64
			   ", %" PRIu64 " bytes saved\n", i, hvtrace_type_str(t->htm_type),
			   t->node, t->chip, t->core, hvtrace_status_str(t->status),
			   t->rc, t->bytes);
	}
	fprintf(stderr, "[ hvtrace: %d of %d targets saved, %" PRIu64 " bytes ]\n",
		s->nr_targets - failed, s->nr_targets, s->total);
}

/* perf is told to stop: end the trace, keep the session event for the data. */
static int hvtrace_stop_trace(struct auxtrace_record *itr)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);
	struct evsel *evsel;

	if (rec->stream.state != HVTRACE_STREAM_MORE)
		return 0;	/* all in already (duration_ms), or broken */
	if (!evlist__enabled(rec->evlist))
		return 0;	/* never enabled: nothing was traced */

	evlist__for_each_entry(rec->evlist, evsel) {
		/* a member alone: PERF_EVENT_IOC_DISABLE without the group flag */
		if (is_hvtrace(rec, evsel) && evsel != rec->session)
			evsel__disable(evsel);
	}
	rec->stopping = true;
	rec->heard = hvtrace_now();
	fprintf(stderr, "[ hvtrace: trace stopped, saving it ]\n");
	return 1;
}

static void hvtrace_aux_saved(struct auxtrace_record *itr, int cpu __maybe_unused,
			      const void *data, size_t len)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);

	rec->heard = hvtrace_now();
	if (hvtrace_stream__feed(&rec->stream, data, len) == HVTRACE_STREAM_ERROR &&
	    !rec->reported) {
		rec->reported = true;
		pr_err("hvtrace: unexpected AUX data: %s\n", rec->stream.error);
	}
}

static enum auxtrace_drain hvtrace_drain_status(struct auxtrace_record *itr)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);

	switch (rec->stream.state) {
	case HVTRACE_STREAM_DONE:
		hvtrace_report(rec);
		return AUXTRACE_DRAIN_DONE;
	case HVTRACE_STREAM_ERROR:
		return AUXTRACE_DRAIN_FAILED;
	case HVTRACE_STREAM_MORE:
	default:
		break;
	}
	if (!rec->stopping)
		return AUXTRACE_DRAIN_PENDING;
	if (rec->timeout && hvtrace_now() - rec->heard > (time_t)rec->timeout) {
		pr_err("hvtrace: no data for %u seconds, giving up; see dmesg and\n"
		       "/sys/kernel/debug/hvtrace/session\n", rec->timeout);
		rec->reported = true;
		return AUXTRACE_DRAIN_FAILED;
	}
	return AUXTRACE_DRAIN_PENDING;
}

static void hvtrace_free(struct auxtrace_record *itr)
{
	struct hvtrace_recording *rec = container_of(itr, struct hvtrace_recording, itr);

	hvtrace_stream__exit(&rec->stream);
	free(rec);
}

static u64 hvtrace_reference(struct auxtrace_record *itr __maybe_unused)
{
	return 0;
}

struct auxtrace_record *hvtrace_recording_init(struct evlist *evlist, int *err)
{
	struct hvtrace_recording *rec;
	struct perf_pmu *pmu;
	struct evsel *evsel;
	bool found = false;

	*err = 0;
	pmu = perf_pmus__find("hvtrace");
	if (!pmu)
		return NULL;
	evlist__for_each_entry(evlist, evsel) {
		if (evsel->core.attr.type == pmu->type)
			found = true;
	}
	if (!found)
		return NULL;

	rec = zalloc(sizeof(*rec));
	if (!rec) {
		*err = -ENOMEM;
		return NULL;
	}
	rec->pmu = pmu;
	rec->timeout = HVTRACE_DEFAULT_TIMEOUT;
	perf_config(hvtrace_config, rec);
	hvtrace_stream__init(&rec->stream);

	rec->itr.recording_options = hvtrace_recording_options;
	rec->itr.info_priv_size = hvtrace_info_priv_size;
	rec->itr.info_fill = hvtrace_info_fill;
	rec->itr.free = hvtrace_free;
	rec->itr.reference = hvtrace_reference;
	rec->itr.stop_trace = hvtrace_stop_trace;
	rec->itr.aux_saved = hvtrace_aux_saved;
	rec->itr.drain_status = hvtrace_drain_status;
	return &rec->itr;
}
