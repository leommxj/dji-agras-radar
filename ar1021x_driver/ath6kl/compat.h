/* SPDX-License-Identifier: ISC */
#ifndef ATH6KL_COMPAT_H
#define ATH6KL_COMPAT_H

#include <linux/timer.h>
#include <linux/version.h>
#include <net/cfg80211.h>

#if __has_include("linux/unaligned.h")
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#ifndef timer_container_of
#define timer_container_of from_timer
#endif

static inline void ath6kl_ch_switch_notify(struct net_device *dev,
					   struct cfg80211_chan_def *chandef)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
	cfg80211_ch_switch_notify(dev, chandef, 0, 0);
#else
	cfg80211_ch_switch_notify(dev, chandef, 0);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
#define ATH6KL_TX_POWER_LINK_PARAM unsigned int link_id,
#else
#define ATH6KL_TX_POWER_LINK_PARAM
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
#define ATH6KL_RADIO_PARAM int radio_idx,
#else
#define ATH6KL_RADIO_PARAM
#endif

#endif
