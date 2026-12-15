/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hvtrace: POWER hypervisor hardware trace (H_HTM) in perf.data
 */
#ifndef __PERF_HVTRACE_H
#define __PERF_HVTRACE_H

#include <linux/types.h>

enum {
	HVTRACE_INFO_PMU_TYPE,
	HVTRACE_INFO_VERSION,
	HVTRACE_INFO_NR_TARGETS,
	HVTRACE_INFO_MAX,
};

#define HVTRACE_AUXTRACE_PRIV_SIZE	(HVTRACE_INFO_MAX * sizeof(u64))

union perf_event;
struct perf_session;
struct evlist;
struct auxtrace_record;

int hvtrace_process_auxtrace_info(union perf_event *event,
				  struct perf_session *session);

/* arch/powerpc: the record side */
struct auxtrace_record *hvtrace_recording_init(struct evlist *evlist, int *err);

#endif /* __PERF_HVTRACE_H */
