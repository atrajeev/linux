/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * hvtrace: the hardware trace (HTM) of a target as perf AUX data.
 *
 * Event layout of the "hvtrace" PMU, as published in its sysfs "format"
 * directory:
 *
 *   config:0-7     htm_type         HVTRACE_TYPE_*
 *   config:8-23    nodeindex        node of the target
 *   config:24-39   nodalchipindex   chip of the target
 *   config:40-55   coreindexonchip  core of the target, core targets only
 *   config1:0-31   duration_ms      session event only, 0 means no limit
 *   config1:32     nowrap           session event only
 *
 * A session is an event group. Its leader is the session event, which names
 * no target and owns the AUX area. The other members each name one target.
 * The trace of a target runs from the first time the session event is
 * scheduled in until that target's event is disabled (or duration_ms is
 * over). After that the traces are dumped into the AUX area, and the session
 * event must stay enabled until the SESSION_END record has been read.
 *
 * The AUX area holds a stream of records:
 *
 *   DATA ... DATA END(0)  DATA ... DATA END(1)  ...  END(n-1)  SESSION_END
 *
 * Every record starts with a struct hvtrace_rec of HVTRACE_REC_SIZE bytes.
 * A DATA record is followed by "len" bytes of the target's trace, and "len"
 * is a multiple of HVTRACE_REC_SIZE, so every record starts at a multiple of
 * that size. Fields are in the byte order of the kernel that wrote the
 * stream. Both CRCs are CRC-32C (Castagnoli, initial value ~0, result
 * inverted; the check value of "123456789" is 0xe3069283). A target that
 * failed still gets its END record, after whatever data was saved before the
 * failure.
 */
#ifndef _UAPI_ASM_POWERPC_HVTRACE_H
#define _UAPI_ASM_POWERPC_HVTRACE_H

#include <linux/const.h>
#include <linux/types.h>

/* config:0-7 */
#define HVTRACE_TYPE_SESSION		0
#define HVTRACE_TYPE_NEST		1
#define HVTRACE_TYPE_CORE		2

/* config1 of the session event */
#define HVTRACE_CONFIG1_DURATION_MASK	0xffffffffULL
#define HVTRACE_CONFIG1_NOWRAP		_BITULL(32)

#define HVTRACE_MAGIC			0x31545648	/* "HVT1" */
#define HVTRACE_VERSION			1
#define HVTRACE_REC_SIZE		128

enum hvtrace_rec_type {
	HVTRACE_REC_DATA		= 1,	/* part of one target's trace */
	HVTRACE_REC_END			= 2,	/* a target has no more data */
	HVTRACE_REC_SESSION_END		= 3,	/* the last record */
};

enum hvtrace_status {
	HVTRACE_ST_OK			= 0,	/* END: the whole trace was dumped */
	HVTRACE_ST_DUMP_FAILED		= 1,	/* END: dumping failed, see rc */
	HVTRACE_ST_NOT_TRACED		= 2,	/* END: start or stop failed, see rc */
	HVTRACE_ST_SOME_FAILED		= 3,	/* SESSION_END: an END was not OK */
};

struct hvtrace_rec {
	__u32	magic;		/* HVTRACE_MAGIC */
	__u16	type;		/* enum hvtrace_rec_type */
	__u16	version;	/* HVTRACE_VERSION */
	__u64	session;	/* random; the same in every record of a session */
	__u32	seq;		/* number of this record, counted from 0 */
	__u16	index;		/* target; SESSION_END: the number of targets */
	__u16	nr_targets;	/* targets in the session */
	__u16	htm_type;	/* target: HVTRACE_TYPE_NEST or _CORE; else 0 */
	__u16	nodeindex;
	__u16	nodalchipindex;
	__u16	coreindexonchip;
	__u64	offset;		/* DATA: where the payload lies in the trace */
	__u64	len;		/* DATA: payload bytes after this header */
	__u64	rc;		/* END: the hcall status of a failure, else 0 */
	__u64	total;		/* END: bytes of the target; SESSION_END: of all */
	__u32	payload_crc;	/* DATA: CRC-32C of the payload */
	__u32	status;		/* END, SESSION_END: enum hvtrace_status */
	__u32	records;	/* END: its DATA records; SESSION_END: all before */
	__u8	reserved[48];	/* zero */
	__u32	hdr_crc;	/* CRC-32C of the 124 bytes before it */
};

#endif /* _UAPI_ASM_POWERPC_HVTRACE_H */
