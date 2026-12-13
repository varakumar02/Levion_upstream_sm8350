/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SCHED_TYPES_H
#define _LINUX_SCHED_TYPES_H

#include <linux/types.h>

/**
 * struct task_cputime - collected CPU time counts
 * @stime:		time spent in kernel mode, in nanoseconds
 * @utime:		time spent in user mode, in nanoseconds
 * @sum_exec_runtime:	total time spent on the CPU, in nanoseconds
 *
 * This structure groups together three kinds of CPU time that are tracked for
 * threads and thread groups.  Most things considering CPU time want to group
 * these counts together and treat all three of them in parallel.
 */
struct task_cputime {
	u64				stime;
	u64				utime;
	unsigned long long		sum_exec_runtime;
};

#ifdef CONFIG_SCHED_BORE
#define BORE_BC_TIMESTAMP_SHIFT 16

struct bore_bc {
	union {
		struct {
			u64 timestamp:48;
			u64 penalty:16;
		};
		u64 value;
	};
};

struct bore_ctx {
	u16 prev_penalty;
	u16 curr_penalty;
	u16 penalty;
	bool stop_update;
	bool futex_waiting;
};
#endif /* CONFIG_SCHED_BORE */

#endif /* _LINUX_SCHED_TYPES_H */
