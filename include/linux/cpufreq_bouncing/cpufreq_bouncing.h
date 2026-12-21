#ifndef __CPUFREQ_BOUNCING_H__
#define __CPUFREQ_BOUNCING_H__

#include <linux/cpufreq.h>

#ifdef CONFIG_OPLUS_FEATURE_CPUFREQ_BOUNCING
/* true when the cap moved, so the governor has to re-evaluate */
bool cb_update(struct cpufreq_policy *pol, u64 time);
unsigned int cb_cap(struct cpufreq_policy *pol, unsigned int freq);
unsigned int cb_get_cap(int cpu);
#else
static inline bool cb_update(struct cpufreq_policy *pol, u64 time) { return false; }
static inline unsigned int cb_cap(struct cpufreq_policy *pol, unsigned int freq) { return freq; }
static inline unsigned int cb_get_cap(int cpu) { return UINT_MAX; }
#endif

#endif
