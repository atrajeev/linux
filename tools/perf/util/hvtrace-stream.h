/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Parser of the hvtrace AUX stream, struct hvtrace_rec records as described
 * in arch/powerpc/include/uapi/asm/hvtrace.h. Plain C with no perf
 * dependencies, so that "perf record" can follow the stream while it is saved,
 * the decoder can check it, and tests can build it on their own.
 */
#ifndef __PERF_HVTRACE_STREAM_H
#define __PERF_HVTRACE_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../../arch/powerpc/include/uapi/asm/hvtrace.h"

#define HVTRACE_MAX_CHUNK		(1ULL << 30)	/* sanity limit on len */

/* One record header, decoded. */
struct hvtrace_rec_info {
	uint16_t	type, version;
	uint64_t	session;
	uint32_t	seq;
	uint16_t	index, nr_targets;
	uint16_t	htm_type, node, chip, core;
	uint64_t	offset, len, total;
	int64_t		rc;
	uint32_t	payload_crc, status, records;
};

struct hvtrace_target_info {
	uint16_t	htm_type, node, chip, core;
	bool		seen;		/* a record of this target was read */
	bool		ended;		/* its END was read */
	uint64_t	bytes;		/* payload bytes read */
	uint32_t	records;	/* DATA records read */
	uint32_t	status;		/* from its END */
	int64_t		rc;
};

enum hvtrace_stream_state {
	HVTRACE_STREAM_MORE,		/* SESSION_END not read yet */
	HVTRACE_STREAM_DONE,		/* SESSION_END read, all consistent */
	HVTRACE_STREAM_ERROR,		/* the stream is not valid; see error */
};

struct hvtrace_stream {
	/* set by the user before the first feed */
	bool		verify_payload;
	void		*ctx;
	/* each record header, once it has been checked */
	void		(*record)(void *ctx, const struct hvtrace_rec_info *r,
				  uint64_t pos);
	/* the payload of DATA records, in pieces */
	void		(*payload)(void *ctx, int index, uint64_t offset,
				   const void *p, size_t len);

	/* results */
	enum hvtrace_stream_state	state;
	char		error[200];
	uint64_t	pos;		/* stream bytes consumed */
	int		nr_targets;	/* -1 until the first record */
	struct hvtrace_target_info	*targets;
	uint64_t	total;		/* payload bytes read */
	uint32_t	session_status;	/* from SESSION_END */

	/* parser state */
	uint8_t		hdr[HVTRACE_REC_SIZE];
	size_t		hdr_len;
	uint64_t	session;
	uint32_t	seq;
	int		cur;		/* target whose records come now */
	uint64_t	left;		/* payload bytes still to come */
	uint64_t	data_offset;	/* of the payload being read */
	uint32_t	crc, want_crc;
};

void hvtrace_stream__init(struct hvtrace_stream *s);
void hvtrace_stream__exit(struct hvtrace_stream *s);
enum hvtrace_stream_state hvtrace_stream__feed(struct hvtrace_stream *s,
					       const void *buf, size_t len);

/* CRC-32C with no inversion: use ~hvtrace_crc32c(~0U, p, len) for the standard value. */
uint32_t hvtrace_crc32c(uint32_t crc, const void *p, size_t len);
const char *hvtrace_status_str(uint32_t status);
const char *hvtrace_type_str(uint16_t htm_type);

#endif /* __PERF_HVTRACE_STREAM_H */
