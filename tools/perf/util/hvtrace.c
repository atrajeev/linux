// SPDX-License-Identifier: GPL-2.0
/*
 * hvtrace: check the POWER hypervisor hardware trace in perf.data, and show
 * its records with "perf report -D". The trace itself is in a format of the
 * hardware; it is written out per target by tools outside perf.
 */
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/kernel.h>
#include <linux/zalloc.h>

#include "auxtrace.h"
#include "color.h"
#include "debug.h"
#include "evsel.h"
#include "hvtrace.h"
#include "hvtrace-stream.h"
#include "session.h"
#include "tool.h"
#include <internal/lib.h>

struct hvtrace {
	struct auxtrace		auxtrace;
	struct hvtrace_stream	stream;
	u32			pmu_type;
	bool			reported;
};

static void hvtrace_dump_record(void *ctx __maybe_unused,
				const struct hvtrace_rec_info *r, uint64_t pos)
{
	static const char * const name[] = { "?", "DATA", "END", "SESSION_END" };

	color_fprintf(stdout, PERF_COLOR_BLUE,
		      ". %#010" PRIx64 " hvtrace %-11s seq %u",
		      pos, name[r->type <= 3 ? r->type : 0], r->seq);
	if (r->type == HVTRACE_REC_SESSION_END) {
		printf(" targets %u bytes %" PRIu64 " %s\n", r->nr_targets,
		       r->total, hvtrace_status_str(r->status));
		return;
	}
	printf(" target %u (%s node %u chip %u", r->index,
	       hvtrace_type_str(r->htm_type), r->node, r->chip);
	if (r->htm_type == 2)
		printf(" core %u", r->core);
	if (r->type == HVTRACE_REC_DATA)
		printf(") offset %#" PRIx64 " len %#" PRIx64 "\n", r->offset, r->len);
	else
		printf(") bytes %" PRIu64 " %s rc %" PRId64 "\n", r->total,
		       hvtrace_status_str(r->status), r->rc);
}

static int hvtrace_process_auxtrace_event(struct perf_session *session,
					  union perf_event *event,
					  const struct perf_tool *tool __maybe_unused)
{
	struct hvtrace *hvt = container_of(session->auxtrace, struct hvtrace, auxtrace);
	int fd = perf_data__fd(session->data);
	u64 size = event->auxtrace.size;
	void *data;
	ssize_t n;

	if (size > SSIZE_MAX)
		return -EINVAL;
	data = malloc(size ? size : 1);
	if (!data)
		return -ENOMEM;
	n = readn(fd, data, size);
	if (n != (ssize_t)size) {
		free(data);
		return n < 0 ? -errno : -EIO;
	}

	if (hvt->stream.state == HVTRACE_STREAM_MORE &&
	    event->auxtrace.offset != hvt->stream.pos) {
		snprintf(hvt->stream.error, sizeof(hvt->stream.error),
			 "AUX data missing at offset %" PRIu64 " (next data at %" PRIu64 ")",
			 (u64)hvt->stream.pos, (u64)event->auxtrace.offset);
		hvt->stream.state = HVTRACE_STREAM_ERROR;
	}
	if (dump_trace)
		printf(". ... hvtrace data: size %#" PRIx64 " bytes\n", size);
	hvtrace_stream__feed(&hvt->stream, data, size);
	free(data);
	return 0;
}

static int hvtrace_process_event(struct perf_session *session __maybe_unused,
				 union perf_event *event __maybe_unused,
				 struct perf_sample *sample __maybe_unused,
				 const struct perf_tool *tool __maybe_unused)
{
	return 0;
}

static void hvtrace_report(struct hvtrace *hvt)
{
	struct hvtrace_stream *s = &hvt->stream;
	int i;

	if (hvt->reported)
		return;
	hvt->reported = true;

	if (s->state == HVTRACE_STREAM_ERROR) {
		pr_err("hvtrace: the trace in this file is not valid: %s\n", s->error);
		return;
	}
	if (s->state == HVTRACE_STREAM_MORE) {
		pr_err("hvtrace: the trace in this file is incomplete (no SESSION_END)\n");
		return;
	}
	for (i = 0; i < s->nr_targets; i++) {
		struct hvtrace_target_info *t = &s->targets[i];

		if (t->status == HVTRACE_ST_OK && !dump_trace)
			continue;
		pr_warning("hvtrace: target %d (%s node %u chip %u core %u): %s, rc %" PRId64
			   ", %" PRIu64 " bytes\n", i, hvtrace_type_str(t->htm_type),
			   t->node, t->chip, t->core, hvtrace_status_str(t->status),
			   t->rc, t->bytes);
	}
}

static int hvtrace_flush(struct perf_session *session,
			 const struct perf_tool *tool __maybe_unused)
{
	hvtrace_report(container_of(session->auxtrace, struct hvtrace, auxtrace));
	return 0;
}

static void hvtrace_free_events(struct perf_session *session __maybe_unused)
{
}

static void hvtrace_free(struct perf_session *session)
{
	struct hvtrace *hvt = container_of(session->auxtrace, struct hvtrace, auxtrace);

	session->auxtrace = NULL;
	hvtrace_stream__exit(&hvt->stream);
	free(hvt);
}

static bool hvtrace_evsel_is_auxtrace(struct perf_session *session,
				      struct evsel *evsel)
{
	struct hvtrace *hvt = container_of(session->auxtrace, struct hvtrace, auxtrace);

	return evsel->core.attr.type == hvt->pmu_type;
}

int hvtrace_process_auxtrace_info(union perf_event *event,
				  struct perf_session *session)
{
	struct perf_record_auxtrace_info *info = &event->auxtrace_info;
	struct hvtrace *hvt;

	if (info->header.size < sizeof(*info) + HVTRACE_AUXTRACE_PRIV_SIZE)
		return -EINVAL;
	if (info->priv[HVTRACE_INFO_VERSION] != HVTRACE_VERSION) {
		pr_err("hvtrace: format version %" PRIu64 " is not supported\n",
		       (u64)info->priv[HVTRACE_INFO_VERSION]);
		return -EINVAL;
	}

	hvt = zalloc(sizeof(*hvt));
	if (!hvt)
		return -ENOMEM;
	hvtrace_stream__init(&hvt->stream);
	hvt->stream.verify_payload = true;
	if (dump_trace)
		hvt->stream.record = hvtrace_dump_record;
	hvt->pmu_type = info->priv[HVTRACE_INFO_PMU_TYPE];

	hvt->auxtrace.process_event = hvtrace_process_event;
	hvt->auxtrace.process_auxtrace_event = hvtrace_process_auxtrace_event;
	hvt->auxtrace.flush_events = hvtrace_flush;
	hvt->auxtrace.free_events = hvtrace_free_events;
	hvt->auxtrace.free = hvtrace_free;
	hvt->auxtrace.evsel_is_auxtrace = hvtrace_evsel_is_auxtrace;
	session->auxtrace = &hvt->auxtrace;

	if (dump_trace)
		fprintf(stdout, "  PMU Type           %" PRIu64 "\n"
			"  Targets            %" PRIu64 "\n",
			(u64)info->priv[HVTRACE_INFO_PMU_TYPE],
			(u64)info->priv[HVTRACE_INFO_NR_TARGETS]);
	return 0;
}
