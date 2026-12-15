// SPDX-License-Identifier: GPL-2.0
/*
 * Parser of the hvtrace AUX stream. Every rule of the format is checked, so a
 * stream that is cut, shifted or corrupted fails instead of being taken as
 * complete: magic, version and header CRC of every record, the session number,
 * record sequence, target order and offsets, the totals of END and
 * SESSION_END, and (if asked) the CRC of every payload.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hvtrace-stream.h"

static uint32_t crc_table[256];

static void crc_init(void)
{
	uint32_t c;
	int i, k;

	if (crc_table[1])
		return;
	for (i = 0; i < 256; i++) {
		c = i;
		for (k = 0; k < 8; k++)
			c = c & 1 ? (c >> 1) ^ 0x82f63b78 : c >> 1;
		crc_table[i] = c;
	}
}

uint32_t hvtrace_crc32c(uint32_t crc, const void *p, size_t len)
{
	const uint8_t *b = p;

	crc_init();
	while (len--)
		crc = crc_table[(crc ^ *b++) & 0xff] ^ (crc >> 8);
	return crc;
}

const char *hvtrace_status_str(uint32_t status)
{
	switch (status) {
	case HVTRACE_ST_OK:		return "ok";
	case HVTRACE_ST_DUMP_FAILED:	return "dump failed";
	case HVTRACE_ST_NOT_TRACED:	return "not traced";
	case HVTRACE_ST_SOME_FAILED:	return "some targets failed";
	default:			return "unknown";
	}
}

const char *hvtrace_type_str(uint16_t htm_type)
{
	return htm_type == 1 ? "nest" : htm_type == 2 ? "core" : "?";
}

void hvtrace_stream__init(struct hvtrace_stream *s)
{
	memset(s, 0, sizeof(*s));
	s->nr_targets = -1;
}

void hvtrace_stream__exit(struct hvtrace_stream *s)
{
	free(s->targets);
	s->targets = NULL;
}

static enum hvtrace_stream_state fail(struct hvtrace_stream *s, const char *fmt, ...)
{
	char msg[sizeof(s->error) - 48];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	snprintf(s->error, sizeof(s->error), "record %u at offset %llu: %s",
		 s->seq, (unsigned long long)(s->pos - s->hdr_len), msg);
	s->state = HVTRACE_STREAM_ERROR;
	return s->state;
}

static void decode(const struct hvtrace_rec *h, struct hvtrace_rec_info *r)
{
	r->type = h->type;
	r->version = h->version;
	r->session = h->session;
	r->seq = h->seq;
	r->index = h->index;
	r->nr_targets = h->nr_targets;
	r->htm_type = h->htm_type;
	r->node = h->nodeindex;
	r->chip = h->nodalchipindex;
	r->core = h->coreindexonchip;
	r->offset = h->offset;
	r->len = h->len;
	r->rc = (int64_t)h->rc;
	r->total = h->total;
	r->payload_crc = h->payload_crc;
	r->status = h->status;
	r->records = h->records;
}

/* The target fields of a record must match what came before for that target. */
static bool same_target(struct hvtrace_target_info *t, const struct hvtrace_rec_info *r)
{
	if (!t->seen) {
		t->seen = true;
		t->htm_type = r->htm_type;
		t->node = r->node;
		t->chip = r->chip;
		t->core = r->core;
		return (r->htm_type == 1 && !r->core) || r->htm_type == 2;
	}
	return t->htm_type == r->htm_type && t->node == r->node &&
	       t->chip == r->chip && t->core == r->core;
}

static enum hvtrace_stream_state check_header(struct hvtrace_stream *s)
{
	struct hvtrace_rec h;
	struct hvtrace_rec_info r;
	struct hvtrace_target_info *t = NULL;
	uint32_t want;
	const uint8_t *p;
	int i;

	memcpy(&h, s->hdr, sizeof(h));
	if (h.magic == __builtin_bswap32(HVTRACE_MAGIC))
		return fail(s, "recorded on a host of the other endianness: not supported");
	if (h.magic != HVTRACE_MAGIC)
		return fail(s, "no record header here (magic %#x)", h.magic);
	want = ~hvtrace_crc32c(~0U, &h, offsetof(struct hvtrace_rec, hdr_crc));
	if (h.hdr_crc != want)
		return fail(s, "header CRC %#x, expected %#x", h.hdr_crc, want);
	decode(&h, &r);
	if (r.version != HVTRACE_VERSION)
		return fail(s, "version %u is not supported", r.version);
	p = h.reserved;
	for (i = 0; i < (int)sizeof(h.reserved); i++)
		if (p[i])
			return fail(s, "reserved bytes are not zero");

	if (s->nr_targets < 0) {
		s->targets = calloc(r.nr_targets ? r.nr_targets : 1, sizeof(*s->targets));
		if (!s->targets)
			return fail(s, "out of memory");
		s->nr_targets = r.nr_targets;
		s->session = r.session;
	}
	if (r.session != s->session)
		return fail(s, "belongs to another session");
	if (r.seq != s->seq)
		return fail(s, "sequence number %u, expected %u", r.seq, s->seq);
	if (r.nr_targets != s->nr_targets)
		return fail(s, "%u targets, expected %d", r.nr_targets, s->nr_targets);

	switch (r.type) {
	case HVTRACE_REC_DATA:
	case HVTRACE_REC_END:
		if (s->cur >= s->nr_targets || r.index != s->cur)
			return fail(s, "target %u, expected %d", r.index, s->cur);
		t = &s->targets[s->cur];
		if (!same_target(t, &r))
			return fail(s, "target fields do not match target %d", s->cur);
		break;
	case HVTRACE_REC_SESSION_END:
		if (s->cur != s->nr_targets || r.index != s->nr_targets)
			return fail(s, "SESSION_END before the last target ended");
		break;
	default:
		return fail(s, "unknown record type %u", r.type);
	}

	switch (r.type) {
	case HVTRACE_REC_DATA:
		if (!r.len || r.len % HVTRACE_REC_SIZE || r.len > HVTRACE_MAX_CHUNK)
			return fail(s, "bad payload length %llu", (unsigned long long)r.len);
		if (r.offset != t->bytes)
			return fail(s, "offset %llu, expected %llu",
				    (unsigned long long)r.offset,
				    (unsigned long long)t->bytes);
		if (r.rc || r.total || r.status || r.records)
			return fail(s, "DATA has END fields set");
		s->left = r.len;
		s->data_offset = r.offset;
		s->crc = ~0U;
		s->want_crc = r.payload_crc;
		t->records++;
		break;
	case HVTRACE_REC_END:
		if (r.len || r.offset || r.payload_crc)
			return fail(s, "END has DATA fields set");
		if (r.total != t->bytes || r.records != t->records)
			return fail(s, "END counts %llu bytes in %u records, read %llu in %u",
				    (unsigned long long)r.total, r.records,
				    (unsigned long long)t->bytes, t->records);
		if (r.status > HVTRACE_ST_NOT_TRACED ||
		    (r.status == HVTRACE_ST_OK) != (r.rc == 0))
			return fail(s, "END status %u with rc %lld", r.status,
				    (long long)r.rc);
		t->ended = true;
		t->status = r.status;
		t->rc = r.rc;
		s->cur++;
		break;
	case HVTRACE_REC_SESSION_END: {
		uint32_t status = HVTRACE_ST_OK;

		for (i = 0; i < s->nr_targets; i++)
			if (s->targets[i].status != HVTRACE_ST_OK)
				status = HVTRACE_ST_SOME_FAILED;
		if (r.total != s->total || r.records != s->seq || r.status != status)
			return fail(s, "SESSION_END totals do not match the stream");
		if (r.len || r.offset || r.rc || r.payload_crc || r.htm_type ||
		    r.node || r.chip || r.core)
			return fail(s, "SESSION_END has target fields set");
		s->session_status = r.status;
		break;
	}
	default:
		break;
	}

	s->seq++;
	if (s->record)
		s->record(s->ctx, &r, s->pos - HVTRACE_REC_SIZE);
	if (r.type == HVTRACE_REC_SESSION_END)
		s->state = HVTRACE_STREAM_DONE;
	return s->state;
}

enum hvtrace_stream_state hvtrace_stream__feed(struct hvtrace_stream *s,
					       const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t n;

	if (s->state == HVTRACE_STREAM_ERROR)
		return s->state;
	if (s->state == HVTRACE_STREAM_DONE) {
		if (len)
			return fail(s, "data after SESSION_END");
		return s->state;
	}

	while (len) {
		if (s->left) {
			n = s->left < len ? s->left : len;
			if (s->verify_payload)
				s->crc = hvtrace_crc32c(s->crc, p, n);
			if (s->payload)
				s->payload(s->ctx, s->cur, s->data_offset, p, n);
			s->data_offset += n;
			s->targets[s->cur].bytes += n;
			s->total += n;
			s->left -= n;
			s->pos += n;
			p += n;
			len -= n;
			if (!s->left && s->verify_payload && ~s->crc != s->want_crc) {
				s->hdr_len = 0;
				return fail(s, "payload CRC %#x, expected %#x", ~s->crc,
					    s->want_crc);
			}
			continue;
		}
		if (s->state == HVTRACE_STREAM_DONE)
			return fail(s, "data after SESSION_END");
		n = HVTRACE_REC_SIZE - s->hdr_len;
		if (n > len)
			n = len;
		memcpy(s->hdr + s->hdr_len, p, n);
		s->hdr_len += n;
		s->pos += n;
		p += n;
		len -= n;
		if (s->hdr_len < HVTRACE_REC_SIZE)
			break;
		if (check_header(s) == HVTRACE_STREAM_ERROR)
			return s->state;
		s->hdr_len = 0;
	}
	return s->state;
}
