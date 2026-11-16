// SPDX-License-Identifier: GPL-2.0-only
/*
 * DNS link-up re-send: queries sent on a cellular data interface right after
 * it comes up are often lost, because the link is not passing traffic yet.
 *  - NETDEV_UP of such an interface starts tracking it;
 *  - until it has received its first packet, POST_ROUTING keeps copies of up
 *    to 20 outgoing DNS queries;
 *  - the first received packet (other than an ICMPv6 router solicitation or
 *    advertisement) re-sends those copies and drops tracking of interfaces
 *    that came up over four seconds ago and stayed silent;
 *  - NETDEV_DOWN drops the copies.
 *
 * Ported from the OnePlus 15 oplus_network_dns_optimizer.ko rtx part
 * (reconstructed source in varakumar02/oplus-op15-modules), with the OPLUS
 * data_module netlink control and its hourly report replaced by the
 * net.dns_optimizer sysctls.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/jiffies.h>
#include <linux/workqueue.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/icmpv6.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/dst.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/net_namespace.h>

#include "dns_optimizer.h"

#define TAG			"dns_rtx"
#define RTX_MAX_SKBS		20
#define RTX_STALE_JIFFIES	(4 * HZ)

#define rtx_dbg(fmt, ...) dns_opt_dbg(TAG, fmt, ##__VA_ARGS__)

/* a cellular interface since it came up */
struct dev_info {
	int ifindex;
	bool rcv_flag;			/* has received a packet */
	u32 rtx_skb_num;
	unsigned long up_jiffies;
	struct list_head list;
	struct work_struct work;
	struct sk_buff *skbs[RTX_MAX_SKBS];
	char ifname[IFNAMSIZ];
};

static DEFINE_SPINLOCK(dev_info_lock);
static LIST_HEAD(dev_info_list);

/*
 * Interfaces that are up but have not received anything yet. Written under
 * dev_info_lock, read without it so that the per-packet hooks cost nothing
 * once the links are running.
 */
static int s_waiting;

static void dev_info_set_rcv(struct dev_info *d, bool rcv)
{
	if (d->rcv_flag == rcv)
		return;
	d->rcv_flag = rcv;
	WRITE_ONCE(s_waiting, s_waiting + (rcv ? -1 : 1));
}

static bool rtx_is_cellular(const struct net_device *dev)
{
	return !strncmp(dev->name, "rmnet_data", 10) || !strncmp(dev->name, "ccmni", 5);
}

static struct dev_info *find_dev_info(int ifindex)
{
	struct dev_info *d;

	list_for_each_entry(d, &dev_info_list, list)
		if (d->ifindex == ifindex)
			return d;
	return NULL;
}

/* called with dev_info_lock held */
static void dev_info_drop_skbs(struct dev_info *d)
{
	u32 i;

	for (i = 0; i < d->rtx_skb_num && i < RTX_MAX_SKBS; i++) {
		kfree_skb(d->skbs[i]);
		d->skbs[i] = NULL;
	}
	d->rtx_skb_num = 0;
}

/* first packet received: re-send the kept queries */
static void dns_rtx_work_func(struct work_struct *work)
{
	struct dev_info *d = container_of(work, struct dev_info, work), *it, *tmp;
	struct sk_buff *skbs[RTX_MAX_SKBS] = {};
	u32 n = 0, i;

	spin_lock_bh(&dev_info_lock);
	if (d->rcv_flag) {
		n = min_t(u32, d->rtx_skb_num, RTX_MAX_SKBS);
		memcpy(skbs, d->skbs, n * sizeof(*skbs));
		memset(d->skbs, 0, sizeof(d->skbs));
		d->rtx_skb_num = 0;
	}
	rtx_dbg("dev_tx:ifindex=%u,ifname=%s,rcv_flag=%u\n", d->ifindex, d->ifname, d->rcv_flag);
	spin_unlock_bh(&dev_info_lock);

	for (i = 0; i < n; i++)
		if (skbs[i])
			dev_queue_xmit(skbs[i]);
	if (n)
		dns_opt_link_resends++;

	/* forget interfaces that came up a while ago and stayed silent */
	spin_lock_bh(&dev_info_lock);
	list_for_each_entry_safe(it, tmp, &dev_info_list, list) {
		if (it == d || it->rcv_flag ||
		    !time_after(jiffies, it->up_jiffies + RTX_STALE_JIFFIES))
			continue;
		dev_info_drop_skbs(it);
		rtx_dbg("dev_free2:ifindex=%u,ifname=%s,rcv_flag=%u\n",
			it->ifindex, it->ifname, it->rcv_flag);
		dev_info_set_rcv(it, true);
		list_del(&it->list);
		kfree(it);
	}
	spin_unlock_bh(&dev_info_lock);
}

/* ---- hooks ------------------------------------------------------------------ */

static unsigned int dns_rtx_query_check(void *priv, struct sk_buff *skb,
					      const struct nf_hook_state *state)
{
	struct dst_entry *dst = skb_dst(skb);
	struct net_device *dev;
	struct sk_buff *copy;
	struct dev_info *d;
	struct udphdr *uh;
	u8 proto;

	if (!READ_ONCE(s_waiting) || !READ_ONCE(dns_opt_link_resend_enable) ||
	    !dst || !dst->dev)
		return NF_ACCEPT;
	dev = dst->dev;
	if (skb->protocol == htons(ETH_P_IPV6))
		proto = ipv6_hdr(skb)->nexthdr;
	else if (skb->protocol == htons(ETH_P_IP))
		proto = ip_hdr(skb)->protocol;
	else
		return NF_ACCEPT;
	if (proto != IPPROTO_UDP)
		return NF_ACCEPT;
	uh = udp_hdr(skb);
	if (uh->dest != htons(53))
		return NF_ACCEPT;
	if (skb->protocol == htons(ETH_P_IP))
		rtx_dbg("skb=%p,src==%pI4,dst=%pI4,sport=%u,dport=%u\n", skb,
			&ip_hdr(skb)->saddr, &ip_hdr(skb)->daddr, ntohs(uh->source), 53);
	if (!rtx_is_cellular(dev))
		return NF_ACCEPT;

	spin_lock_bh(&dev_info_lock);
	d = find_dev_info(dev->ifindex);
	if (d && !d->rcv_flag && d->rtx_skb_num < RTX_MAX_SKBS) {
		copy = skb_copy(skb, GFP_ATOMIC);
		if (!copy) {
			rtx_dbg("skb_copy fail, ifname=%s, rtx_skb_num=%u\n", dev->name,
				d->rtx_skb_num);
		} else {
			nf_reset_ct(copy);
			nf_ct_set(copy, NULL, IP_CT_UNTRACKED);
			d->skbs[d->rtx_skb_num++] = copy;
			rtx_dbg("skb_copy success, ifname=%s,rtx_skb_num=%u,skb=%p,nskb=%p\n",
				dev->name, d->rtx_skb_num, skb, copy);
		}
	}
	spin_unlock_bh(&dev_info_lock);
	return NF_ACCEPT;
}

static unsigned int dns_rtx_input_check(void *priv, struct sk_buff *skb,
						   const struct nf_hook_state *state)
{
	struct net_device *dev = skb->dev;
	struct dev_info *d;

	if (!READ_ONCE(s_waiting) || !dev || !rtx_is_cellular(dev))
		return NF_ACCEPT;
	/* router solicitations/advertisements do not prove the link works */
	if (skb->protocol == htons(ETH_P_IPV6) && ipv6_hdr(skb)->nexthdr == IPPROTO_ICMPV6 &&
	    (icmp6_hdr(skb)->icmp6_type == NDISC_ROUTER_SOLICITATION ||
	     icmp6_hdr(skb)->icmp6_type == NDISC_ROUTER_ADVERTISEMENT))
		return NF_ACCEPT;

	spin_lock_bh(&dev_info_lock);
	d = find_dev_info(dev->ifindex);
	if (d && !d->rcv_flag) {
		dev_info_set_rcv(d, true);
		rtx_dbg("schedule_work:ifindex=%u,ifname=%s\n", d->ifindex, d->ifname);
		queue_work(system_wq, &d->work);
	}
	spin_unlock_bh(&dev_info_lock);
	return NF_ACCEPT;
}

static const struct nf_hook_ops dns_rtx_netfilter_ops[] = {
	{ .hook = dns_rtx_query_check, .pf = NFPROTO_IPV4,
	  .hooknum = NF_INET_POST_ROUTING, .priority = 101 },
	{ .hook = dns_rtx_query_check, .pf = NFPROTO_IPV6,
	  .hooknum = NF_INET_POST_ROUTING, .priority = 101 },
	{ .hook = dns_rtx_input_check, .pf = NFPROTO_IPV4,
	  .hooknum = NF_INET_LOCAL_IN, .priority = -151 },
	{ .hook = dns_rtx_input_check, .pf = NFPROTO_IPV6,
	  .hooknum = NF_INET_LOCAL_IN, .priority = -151 },
};

/* ---- interface tracking ----------------------------------------------------- */

static int dns_rtx_netdev_event(struct notifier_block *nb, unsigned long event,
				     void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct dev_info *d, *nd;

	if (!rtx_is_cellular(dev))
		return NOTIFY_DONE;
	rtx_dbg("data:dev->name=%s,dev_state=%lu,event=%lu\n", dev->name, dev->state, event);

	if (event == NETDEV_DOWN) {
		spin_lock_bh(&dev_info_lock);
		d = find_dev_info(dev->ifindex);
		if (d) {
			dev_info_drop_skbs(d);
			dev_info_set_rcv(d, true);
		}
		spin_unlock_bh(&dev_info_lock);
		return NOTIFY_DONE;
	}
	if (event != NETDEV_UP || !READ_ONCE(dns_opt_link_resend_enable))
		return NOTIFY_DONE;

	/* (re)start tracking: take the entry off the list to cancel its work */
	spin_lock_bh(&dev_info_lock);
	d = find_dev_info(dev->ifindex);
	if (d)
		list_del_init(&d->list);
	spin_unlock_bh(&dev_info_lock);

	if (d) {
		cancel_work_sync(&d->work);
		rtx_dbg("already tracked,old_if=%d,new_if=%d,old_ifname=%s,new_ifname=%s\n",
			d->ifindex, dev->ifindex, d->ifname, dev->name);
	} else {
		nd = kzalloc(sizeof(*nd), GFP_KERNEL);
		if (!nd)
			return NOTIFY_DONE;
		nd->rcv_flag = true;	/* counted as waiting below */
		nd->ifindex = dev->ifindex;
		INIT_WORK(&nd->work, dns_rtx_work_func);
		INIT_LIST_HEAD(&nd->list);
		d = nd;
		rtx_dbg("dev_alloc,if=%d,ifname=%s\n", dev->ifindex, dev->name);
	}

	spin_lock_bh(&dev_info_lock);
	strscpy(d->ifname, dev->name, sizeof(d->ifname));
	dev_info_set_rcv(d, false);
	d->up_jiffies = jiffies;
	dev_info_drop_skbs(d);
	list_add(&d->list, &dev_info_list);
	spin_unlock_bh(&dev_info_lock);
	return NOTIFY_DONE;
}

static struct notifier_block dns_rtx_netdev_notifier = {
	.notifier_call = dns_rtx_netdev_event,
};

/* ---- init / exit ------------------------------------------------------------ */

int dns_rtx_init(void)
{
	int ret;

	ret = nf_register_net_hooks(&init_net, dns_rtx_netfilter_ops,
				    ARRAY_SIZE(dns_rtx_netfilter_ops));
	if (ret) {
		pr_err("[%s]: netfilter register failed, ret=%d\n", TAG, ret);
		return ret;
	}
	ret = register_netdevice_notifier(&dns_rtx_netdev_notifier);
	if (ret) {
		pr_err("[%s]: netdevice notifier failed, ret=%d\n", TAG, ret);
		nf_unregister_net_hooks(&init_net, dns_rtx_netfilter_ops,
					ARRAY_SIZE(dns_rtx_netfilter_ops));
	}
	return ret;
}

void dns_rtx_exit(void)
{
	struct dev_info *d, *tmp;
	LIST_HEAD(devs);

	nf_unregister_net_hooks(&init_net, dns_rtx_netfilter_ops,
				ARRAY_SIZE(dns_rtx_netfilter_ops));
	unregister_netdevice_notifier(&dns_rtx_netdev_notifier);

	spin_lock_bh(&dev_info_lock);
	list_splice_init(&dev_info_list, &devs);
	spin_unlock_bh(&dev_info_lock);
	list_for_each_entry_safe(d, tmp, &devs, list) {
		cancel_work_sync(&d->work);
		dev_info_drop_skbs(d);
		kfree(d);
	}
}
