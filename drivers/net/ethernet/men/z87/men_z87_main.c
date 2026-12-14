// SPDX-License-Identifier: GPL-2.0-only
/* men_z87_main.c: MEN Z087 ethernet driver.
 *
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#include <linux/mcb.h>
#include <linux/dma-mapping.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/netdevice.h>
#include <linux/workqueue.h>
#include <linux/interrupt.h>
#include <linux/spinlock.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/kernel.h>

#include <linux/skbuff.h>
#include <linux/types.h>
#include <linux/fcntl.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/i2c.h>
#include <linux/pci.h>
#include <asm/page.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/crc32.h>
#include <net/netdev_queues.h>

#include "men_z87_main.h"
#include "men_z87_hw.h"
#include "men_z87_i2c.h"
#include "men_z87_phy.h"

/* common driver defines */
#define MEN_ETH_ID_Z087		0x57
#define Z087_IDLE_POLL_US	10
#define Z087_IDLE_TIMEOUT_US	10000
#define Z087_ETHBUF_SIZE	0x1000		/* size of 1 BD, PAGESZ aligned */
#define Z087_CFGREG_SIZE	0x800		/* all from MODER to last Rx BD */
#define Z087_WD_TX_TIMEOUT		(5 * HZ)	/* 5 seconds TX wait timeout */
#define Z087_PACKLEN_DEFAULT	0x003c05fc	/* packet length defaults (without FCS) */

#define Z87_DEF_MSG_ENABLE	  \
	(NETIF_MSG_DRV		| \
	 NETIF_MSG_PROBE	| \
	 NETIF_MSG_LINK		| \
	 NETIF_MSG_TIMER	| \
	 NETIF_MSG_IFDOWN	| \
	 NETIF_MSG_IFUP		| \
	 NETIF_MSG_RX_ERR	| \
	 NETIF_MSG_TX_ERR)

/* MCAST defines */
#define MCAST_MULT_SHFT		26	/* bit shift to calculate hash bin */
#define MCAST_HASH_MASK		0x3f	/* pass up only lower 6 bit */

/* IRQ defines */
#define Z087_IRQ_TX		(OETH_INT_TXF | OETH_INT_TXE)
#define Z087_IRQ_RX		(OETH_INT_RXF | OETH_INT_RXE)
#define Z087_IRQ_ALL		(Z087_IRQ_TX | Z087_IRQ_RX)

static void z87_save_mac(struct net_device *dev, const u8 *mac)
{
	z87_write32(dev, Z087_REG_MAC_ADDR0,
		    mac[2] << 24 |
		    mac[3] << 16 |
		    mac[4] << 8 |
		    mac[5]
	);

	z87_write32(dev, Z087_REG_MAC_ADDR1, mac[0] << 8 | mac[1]);
}

static void z87_load_mac(struct net_device *dev, u8 *mac)
{
	u32 mac0_reg = 0, mac1_reg = 0;

	mac0_reg = z87_read32(dev, Z087_REG_MAC_ADDR0);
	mac1_reg = z87_read32(dev, Z087_REG_MAC_ADDR1);

	mac[0] = (mac1_reg >> 8) & 0xff;
	mac[1] = (mac1_reg >> 0) & 0xff;
	mac[2] = (mac0_reg >> 24) & 0xff;
	mac[3] = (mac0_reg >> 16) & 0xff;
	mac[4] = (mac0_reg >> 8) & 0xff;
	mac[5] = (mac0_reg >> 0) & 0xff;
}

static void z87_hash_table_setup(struct net_device *dev)
{
	struct netdev_hw_addr *ha = NULL;
	u32 bin_pos = 0;
	u32 hash0 = 0;
	u32 hash1 = 0;
	u32 crc;

	if (dev->flags & IFF_ALLMULTI) {
		/* Every multicast hash bin must match in all-multicast mode. */
		hash0 = 0xffffffff;
		hash1 = 0xffffffff;
	} else {
		netdev_for_each_mc_addr(ha, dev) {
			crc = ether_crc(ETH_ALEN, ha->addr);
			bin_pos = ((crc >> MCAST_MULT_SHFT) & MCAST_HASH_MASK);

			if (bin_pos > 31)
				hash1 |= BIT(bin_pos - 32);
			else
				hash0 |= BIT(bin_pos);
		}
	}

	z87_write32(dev, Z087_REG_HASH_ADDR0, hash0);
	z87_write32(dev, Z087_REG_HASH_ADDR1, hash1);
}

static void z87_set_rx_mode(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned long flags;

	raw_spin_lock_irqsave(&np->lock, flags);

	if (dev->flags & IFF_PROMISC) {
		if (!(z87_read32(dev, Z087_REG_MODER) & OETH_MODER_PRO))
			z87_set_mode_flags(dev, OETH_MODER_PRO);
	} else {
		if (z87_read32(dev, Z087_REG_MODER) & OETH_MODER_PRO)
			z87_clear_mode_flags(dev, OETH_MODER_PRO);
	}

	z87_hash_table_setup(dev);

	raw_spin_unlock_irqrestore(&np->lock, flags);
}

static inline int z87_tx_full(struct net_device *dev, int idx)
{
	if (idx < 32)
		return ~z87_read32(dev, Z087_REG_TXEMPTY0) & (BIT(idx));
	else
		return ~z87_read32(dev, Z087_REG_TXEMPTY1) & (BIT(idx - 32));
}

static inline void z87_tx_doorbell(struct net_device *dev, int idx)
{
	if (idx < 32)
		z87_write32(dev, Z087_REG_TXEMPTY0, BIT(idx));
	else
		z87_write32(dev, Z087_REG_TXEMPTY1, BIT(idx - 32));
}

static inline void z87_rx_complete(struct net_device *dev, int idx)
{
	if (idx < 32)
		z87_write32(dev, Z087_REG_RXEMPTY0, BIT(idx));
	else
		z87_write32(dev, Z087_REG_RXEMPTY1, BIT(idx - 32));
}

static int z87_set_mac_address(struct net_device *dev, void *p)
{
	struct sockaddr *addr = p;
	int res;

	res = eth_prepare_mac_addr_change(dev, p);
	if (res < 0) {
		netdev_err(dev, "Failed to prepare MAC address change\n");
		return res;
	}

	z87_save_mac(dev, addr->sa_data);

	eth_commit_mac_addr_change(dev, p);

	return 0;
}

static int z87_alloc_rx_bd(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	u32 i = 0, failed_idx = 0;
	dma_addr_t mem_hw_dma = 0;
	void *mem_virt_dma = NULL;

	for (i = 0; i < Z087_RBD_NUM; i++) {
		mem_virt_dma = dma_alloc_coherent(np->dma_dev, Z087_ETHBUF_SIZE,
						  &mem_hw_dma, GFP_KERNEL);
		if (!mem_virt_dma) {
			failed_idx = i;
			netdev_err(dev, "Failed to allocate Rx buffer %d\n", i);
			goto free_previous_rx_bd;
		}

		np->rx_bd[i].addr = mem_virt_dma;
		np->rx_bd[i].dma = mem_hw_dma;

		z87_rbd_set_addr(np, i, mem_hw_dma);
	}

	return 0;

free_previous_rx_bd:
	for (i = 0; i < failed_idx; i++) {
		if (np->rx_bd[i].addr) {
			dma_free_coherent(np->dma_dev, Z087_ETHBUF_SIZE,
					  (void *)np->rx_bd[i].addr, np->rx_bd[i].dma);
			np->rx_bd[i].addr = NULL;
			np->rx_bd[i].dma = 0;
		}
	}

	return -ENOMEM;
}

static void z87_free_rx_bd(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	u32 i = 0;

	for (i = 0; i < Z087_RBD_NUM; i++) {
		/* Complete any pending RX for this BD */
		z87_rx_complete(dev, i);
		z87_rbd_set_addr(np, i, 0);

		if (np->rx_bd[i].addr) {
			dma_free_coherent(np->dma_dev, Z087_ETHBUF_SIZE,
					  (void *)np->rx_bd[i].addr, np->rx_bd[i].dma);
			np->rx_bd[i].addr = NULL;
			np->rx_bd[i].dma = 0;
		}
	}
}

static int z87_bd_setup(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	int res;

	memset((char *)np->bd_base, 0x00, Z087_BD_AREA_SIZE);

	/* Alloc Receive BDs */
	res = z87_alloc_rx_bd(dev);
	if (res < 0) {
		netdev_err(dev, "Failed to allocate Rx BDs\n");
		return res;
	}

	return 0;
}

static int z87_dev_register(struct net_device *dev)
{
	int res;

	/* Tell the stack that the hardware handles the FCS */
	dev->hw_features |= NETIF_F_RXFCS;

	/* Tell explicitly the stack not support SG, FRAGLIST, and GSO */
	dev->hw_features &= ~(NETIF_F_SG | NETIF_F_FRAGLIST | NETIF_F_GSO_MASK);
	dev->vlan_features |= dev->hw_features;
	dev->features |= (dev->hw_features & ~NETIF_F_RXFCS);

	dev->watchdog_timeo = Z087_WD_TX_TIMEOUT;

	/* Tell the stack the maximum number of segments for TSO */
	netif_set_tso_max_segs(dev, 1);

	res = register_netdev(dev);
	if (res < 0)
		return res;

	return 0;
}

static bool z87_rx_bd_errors(struct net_device *dev, unsigned int idx)
{
	const u16 rx_err_mask = OETH_RX_BD_OVERRUN | OETH_RX_BD_INVSYMB |
		OETH_RX_BD_DRIBBLE | OETH_RX_BD_TOOLONG |
		OETH_RX_BD_SHORT | OETH_RX_BD_CRCERR |
		OETH_RX_BD_LATECOL;
	struct z87_private *np = netdev_priv(dev);
	u16 rx_err_flags;

	rx_err_flags = z87_rbd_get_flags(np, idx, rx_err_mask);
	if (!rx_err_flags)
		return false;

	if (rx_err_flags & OETH_RX_BD_OVERRUN)
		DEV_STATS_INC(dev, rx_over_errors);

	if (rx_err_flags & OETH_RX_BD_INVSYMB)
		DEV_STATS_INC(dev, rx_frame_errors);

	if (rx_err_flags & OETH_RX_BD_DRIBBLE)
		DEV_STATS_INC(dev, rx_frame_errors);

	if (rx_err_flags & OETH_RX_BD_TOOLONG)
		DEV_STATS_INC(dev, rx_length_errors);

	if (rx_err_flags & OETH_RX_BD_SHORT)
		DEV_STATS_INC(dev, rx_length_errors);

	if (rx_err_flags & OETH_RX_BD_CRCERR)
		DEV_STATS_INC(dev, rx_crc_errors);

	if (rx_err_flags & OETH_RX_BD_LATECOL)
		DEV_STATS_INC(dev, collisions);

	DEV_STATS_INC(dev, rx_errors);

	z87_rbd_clear_flags(np, idx, rx_err_mask);

	return true;
}

static void z87_tx_bd_errors(struct net_device *dev, int idx)
{
	const u16 tx_err_mask = OETH_TX_BD_DEFER | OETH_TX_BD_CARRIER |
		OETH_TX_BD_UNDERRUN | OETH_TX_BD_RETLIM |
		OETH_TX_BD_LATECOL | OETH_TX_BD_RETRY;
	struct z87_private *np = netdev_priv(dev);
	u16 tx_bd_flags;

	tx_bd_flags = z87_tbd_get_flags(np, idx, tx_err_mask);
	if (!tx_bd_flags)
		return;

	if (tx_bd_flags & OETH_TX_BD_CARRIER)
		DEV_STATS_INC(dev, tx_carrier_errors);

	if (tx_bd_flags & OETH_TX_BD_UNDERRUN)
		DEV_STATS_INC(dev, tx_fifo_errors);

	if (tx_bd_flags & OETH_TX_BD_RETLIM)
		DEV_STATS_INC(dev, tx_aborted_errors);

	if (tx_bd_flags & OETH_TX_BD_LATECOL)
		DEV_STATS_INC(dev, tx_window_errors);

	DEV_STATS_INC(dev, tx_errors);
	DEV_STATS_ADD(dev, collisions, (tx_bd_flags & OETH_TX_BD_RETRY) >> 4);

	z87_tbd_clear_flags(np, idx, tx_err_mask);
}

static int z87_wait_core_idle(struct net_device *dev)
{
	const u32 idle_mask = OETH_MODER_RX_IDLE | OETH_MODER_TX_IDLE;
	u32 status;
	int res;

	res = read_poll_timeout(z87_read32, status,
				(status & idle_mask) == idle_mask,
				Z087_IDLE_POLL_US, Z087_IDLE_TIMEOUT_US,
				false, dev, Z087_REG_MODER);
	if (res)
		netdev_err(dev, "Core idle timeout: MODER=0x%08x\n", status);

	return res;
}

static int z87_core_reset(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned long flags;
	int res;

	/*
	 * Clearing RXEN/TXEN resets the RX/TX areas. Both IDLE bits must
	 * be set before the Wishbone area can safely be reconfigured.
	 * Pending descriptors need not be consumed while reset is asserted.
	 */
	raw_spin_lock_irqsave(&np->lock, flags);
	z87_clear_mode_flags(dev, OETH_MODER_RXEN | OETH_MODER_TXEN);
	raw_spin_unlock_irqrestore(&np->lock, flags);

	res = z87_wait_core_idle(dev);
	if (res < 0)
		return res;

	z87_write32(dev, Z087_REG_BDSTART, 0);

	/* Flush the descriptor-table detach before releasing DMA memory. */
	z87_read32(dev, Z087_REG_BDSTART);

	/* Confirm both engines are still idle after the table detach. */
	return z87_wait_core_idle(dev);
}

static void z87_clean_tx_ring(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	int i;

	spin_lock_bh(&np->tx_lock);

	for (i = 0; i < Z087_TBD_NUM; i++) {
		if (np->tx_bd[i].skb) {
			dma_unmap_single(np->dma_dev, np->tx_bd[i].dma,
					 (size_t)np->tx_bd[i].skb->len, DMA_TO_DEVICE);
			dev_kfree_skb_any(np->tx_bd[i].skb);
			np->tx_bd[i].skb = NULL;
			np->tx_bd[i].dma = 0;
			DEV_STATS_INC(dev, tx_dropped);
		}
	}

	np->cur_tx = 0;
	np->dty_tx = 0;

	netdev_reset_queue(dev);

	spin_unlock_bh(&np->tx_lock);
}

static int z87_chipset_init(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned long flags;
	int res;

	res = z87_core_reset(dev);
	if (res < 0) {
		netdev_err(dev, "Failed to reset core\n");
		return res;
	}

	raw_spin_lock_irqsave(&np->lock, flags);

	z87_set_mode_flags(dev, np->features);

	z87_write32(dev, Z087_REG_PACKLEN, Z087_PACKLEN_DEFAULT);

	/* attach BD desc table address to hardware */
	z87_write32(dev, Z087_REG_BDSTART, np->bd_hw);

	/* initialize all 64 Rx BDs as empty (ready for hardware) */
	z87_write32(dev, Z087_REG_RXEMPTY0, 0xffffffff);
	z87_write32(dev, Z087_REG_RXEMPTY1, 0xffffffff);

	raw_spin_unlock_irqrestore(&np->lock, flags);

	/* set management indices */
	np->cur_tx = 0;
	np->dty_tx = 0;
	np->cur_rx = 0;

	return 0;
}

/* Retry quiescing a core that failed to stop; release retained DMA buffers on success */
static int z87_hw_recover(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	int res;

	if (!test_bit(__Z87_HW_DEAD, &np->state))
		return 0;

	res = z87_core_reset(dev);
	if (res < 0)
		return res;

	z87_clean_tx_ring(dev);
	z87_free_rx_bd(dev);

	clear_bit(__Z87_HW_DEAD, &np->state);

	return 0;
}

static int z87_release_tx(struct net_device *dev, int idx, int budget)
{
	struct z87_private *np = netdev_priv(dev);
	struct sk_buff *skb;
	int bytes = 0;

	z87_tx_bd_errors(dev, idx);

	skb = np->tx_bd[idx].skb;

	if (likely(skb)) {
		dma_unmap_single(np->dma_dev, np->tx_bd[idx].dma,
				 (size_t)skb->len, DMA_TO_DEVICE);
		bytes = skb->len;
		np->tx_bd[idx].skb = NULL;
		napi_consume_skb(skb, budget);
	}

	return bytes;
}

static void z87_reclaim_tx(struct net_device *dev, int budget)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned int tx0, tx1;
	int released = 0;
	int bytes = 0;
	u64 tx_reg;

	spin_lock_bh(&np->tx_lock);

	tx0 = z87_read32(dev, Z087_REG_TXEMPTY0);
	tx1 = z87_read32(dev, Z087_REG_TXEMPTY1);

	tx_reg = ((u64)tx1 << 32) | tx0;

	while (np->dty_tx != np->cur_tx) {
		unsigned int entry = np->dty_tx & (Z087_TBD_NUM - 1);

		if (!(tx_reg & BIT_ULL(entry)))
			break;

		bytes += z87_release_tx(dev, entry, budget);
		released++;
		np->dty_tx++;
	}

	if (released)
		netdev_completed_queue(dev, released, bytes);

	if (!test_bit(__Z87_DOWN, &np->state) && netif_queue_stopped(dev) &&
	    (np->cur_tx - np->dty_tx) <= (Z087_TBD_NUM / 2))
		netif_wake_queue(dev);

	spin_unlock_bh(&np->tx_lock);
}

static int z87_hw_start(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned long flags;
	int res;

	res = z87_hw_recover(dev);
	if (res < 0) {
		netdev_err(dev, "Hardware still not idle, refusing to start\n");
		return res;
	}

	res = z87_chipset_init(dev);
	if (res < 0) {
		netdev_err(dev, "Failed to initialize chipset\n");
		return res;
	}

	/* setup the Tx/Rx buffer descriptors */
	res = z87_bd_setup(dev);
	if (res < 0) {
		netdev_err(dev, "Failed to setup BDs\n");
		return res;
	}

	napi_enable(&np->napi);

	raw_spin_lock_irqsave(&np->lock, flags);
	clear_bit(__Z87_DOWN, &np->state);

	/* clear any pending spurious IRQs */
	z87_write32(dev, Z087_REG_INT_SRC, Z087_IRQ_ALL);
	z87_enable_irqs(dev, Z087_IRQ_ALL);

	/* tell hardware we are ready */
	z87_set_mode_flags(dev, OETH_MODER_RXEN | OETH_MODER_TXEN);

	raw_spin_unlock_irqrestore(&np->lock, flags);

	phylink_start(np->phy.phylink);

	return 0;
}

static int z87_hw_stop(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	unsigned long flags;
	int res;

	/* already stopped by a previous failed attempt (napi disabled, phy stopped) */
	if (test_bit(__Z87_HW_DEAD, &np->state))
		return -EIO;

	spin_lock_bh(&np->tx_lock);
	set_bit(__Z87_DOWN, &np->state);
	spin_unlock_bh(&np->tx_lock);
	netif_tx_disable(dev);

	phylink_stop(np->phy.phylink);

	raw_spin_lock_irqsave(&np->lock, flags);

	/* disable all IRQs */
	z87_disable_irqs(dev, Z087_IRQ_ALL);
	z87_read32(dev, Z087_REG_INT_MASK);

	/* clean spurious left IRQs */
	z87_write32(dev, Z087_REG_INT_SRC, 0x7f);

	raw_spin_unlock_irqrestore(&np->lock, flags);

	synchronize_irq(dev->irq);
	napi_disable(&np->napi);

	/* reset the core, leave DMA engine idle prior to freeing buffers */
	res = z87_core_reset(dev);
	if (res < 0) {
		set_bit(__Z87_HW_DEAD, &np->state);

		/* Do not free DMA memory: hardware might still be accessing it */
		return res;
	}

	/* reclaim any completed Tx BDs */
	z87_reclaim_tx(dev, 0);

	/* clean and free any uncompleted Tx BDs */
	z87_clean_tx_ring(dev);

	/* free all Rx buffers */
	z87_free_rx_bd(dev);

	return 0;
}

static void z87_reset_task(struct work_struct *work)
{
	struct z87_private *np = container_of(work,
					      struct z87_private,
					      reset_task);
	struct net_device *dev = np->dev;
	bool queue_stopped, tx_full;

	/* On contention, the next watchdog timeout calls us again */
	if (!rtnl_trylock())
		return;

	if (!netif_running(dev) || !netif_carrier_ok(dev))
		goto unlock;

	spin_lock_bh(&np->tx_lock);
	queue_stopped = netif_queue_stopped(dev);
	tx_full = z87_tx_full(dev, np->cur_tx & (Z087_TBD_NUM - 1));
	spin_unlock_bh(&np->tx_lock);

	netdev_err(dev, "%s: NETDEV WATCHDOG timeout! (queue %s, %s)\n",
		   dev->name,
		   queue_stopped ? "stopped" : "running",
		   tx_full ? "full" : "empty");

	if (z87_hw_stop(dev) < 0)
		goto unlock;
	if (z87_hw_start(dev) < 0)
		goto unlock;

	spin_lock_bh(&np->tx_lock);
	DEV_STATS_INC(dev, tx_errors);
	spin_unlock_bh(&np->tx_lock);

	if (netif_queue_stopped(dev))
		netif_wake_queue(dev);

unlock:
	rtnl_unlock();
}

static void z87_tx_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct z87_private *np = netdev_priv(dev);

	schedule_work(&np->reset_task);
}

static inline bool z87_rx_bd_is_full(u32 rx0, u32 rx1, unsigned int pos)
{
	return (pos < 32) ? !!(rx0 & BIT(pos)) : !!(rx1 & BIT(pos - 32));
}

static inline int z87_next_bd(int pos, int width)
{
	return (pos + 1) % width;
}

static void z87_pass_packet(struct napi_struct *napi, unsigned int idx)
{
	struct z87_private *np = container_of(napi, struct z87_private, napi);
	struct net_device *dev = np->dev;
	struct sk_buff *skb = NULL;
	u32 pkt_len = 0;

	if (unlikely(z87_rx_bd_errors(dev, idx)))
		goto out_err;

	pkt_len	= z87_rbd_get_len(np, idx);

	if (unlikely(!np->rx_bd[idx].addr)) {
		DEV_STATS_INC(dev, rx_errors);
		goto out_err;
	}

	if (likely(!(dev->features & NETIF_F_RXFCS))) {
		if (unlikely(pkt_len <= ETH_FCS_LEN)) {
			DEV_STATS_INC(dev, rx_length_errors);
			DEV_STATS_INC(dev, rx_errors);
			goto out_err;
		}
		pkt_len -= ETH_FCS_LEN;
	}

	if (unlikely(pkt_len < ETH_HLEN) ||
	    unlikely(pkt_len > Z087_ETHBUF_SIZE)) {
		DEV_STATS_INC(dev, rx_length_errors);
		DEV_STATS_INC(dev, rx_errors);
		goto out_err;
	}

	skb = dev_alloc_skb(pkt_len + NET_IP_ALIGN);

	if (unlikely(!skb)) {
		DEV_STATS_INC(dev, rx_dropped);
		goto out_err;
	}

	skb->dev = dev;

	/* 16 byte align the IP fields. */
	skb_reserve(skb, NET_IP_ALIGN);
	skb_copy_to_linear_data(skb, (np->rx_bd[idx].addr), pkt_len);

	skb_put(skb, pkt_len);
	skb->protocol = eth_type_trans(skb, dev);

	/* tell network stack... */
	dev_sw_netstats_rx_add(dev, pkt_len);
	napi_gro_receive(napi, skb);

out_err:
	/* clean processed Rx BD nonempty Flag */
	z87_rx_complete(dev, idx);
}

static int z87_process_rx(struct napi_struct *napi, int weight)
{
	struct z87_private *np = container_of(napi, struct z87_private, napi);
	u32 cur_rx = np->cur_rx;
	struct net_device *dev = np->dev;
	unsigned int rx0, rx1;
	int i, frames = 0;
	u64 rx_reg;

	rx0 = z87_read32(dev, Z087_REG_RXEMPTY0);
	rx1 = z87_read32(dev, Z087_REG_RXEMPTY1);
	rx_reg = ((u64)rx1 << 32) | rx0;

	if (rx_reg & BIT_ULL(cur_rx))
		return 0;

	for (i = 0; i < weight; i++) {
		z87_pass_packet(napi, cur_rx);
		frames++;

		cur_rx = z87_next_bd(cur_rx, Z087_RBD_NUM);
		np->cur_rx = cur_rx;

		/* are we done ? */
		if (rx_reg & BIT_ULL(cur_rx))
			break;
	}

	return frames;
}

static int z87_poll(struct napi_struct *napi, int budget)
{
	struct z87_private *np = container_of(napi, struct z87_private, napi);
	struct net_device *dev = np->dev;
	unsigned long flags;
	int npackets = 0;

	z87_reclaim_tx(dev, budget);

	npackets = z87_process_rx(napi, budget);

	if (npackets < budget && napi_complete_done(napi, npackets)) {
		raw_spin_lock_irqsave(&np->lock, flags);
		if (!test_bit(__Z87_DOWN, &np->state))
			z87_enable_irqs(dev, Z087_IRQ_ALL);
		raw_spin_unlock_irqrestore(&np->lock, flags);
	}

	return npackets;
}

static irqreturn_t z87_irq(int irq, void *dev_id)
{
	struct net_device *dev = (struct net_device *)dev_id;
	struct z87_private *np = netdev_priv(dev);
	u32 status, mask;

	raw_spin_lock(&np->lock);

	status = z87_read32(dev, Z087_REG_INT_SRC) & Z087_IRQ_ALL;
	mask = z87_read32(dev, Z087_REG_INT_MASK);

	status &= mask;

	if (unlikely(!status)) {
		raw_spin_unlock(&np->lock);
		return IRQ_NONE;
	}

	/* acknowledge interrupts */
	z87_write32(dev, Z087_REG_INT_SRC, status);

	/* disable interrupts */
	z87_disable_irqs(dev, Z087_IRQ_ALL);

	if (likely(!test_bit(__Z87_DOWN, &np->state) &&
		   napi_schedule_prep(&np->napi)))
		__napi_schedule(&np->napi);

	raw_spin_unlock(&np->lock);

	return IRQ_HANDLED;
}

static int z87_open(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	int res;

	res = phylink_connect_phy(np->phy.phylink, np->phy.phydev);
	if (res < 0) {
		netdev_err(dev, "unable to connect PHY: %d\n", res);
		return res;
	}

	res = request_irq(dev->irq, z87_irq, IRQF_SHARED, dev->name, dev);
	if (res < 0) {
		netdev_err(dev, "*** unable to get IRQ %d.\n", dev->irq);
		goto disconnect_phy;
	}

	res = z87_hw_start(dev);
	if (res < 0) {
		netdev_err(dev, "*** hardware start failed!\n");
		goto release_irq;
	}

	return 0;

release_irq:
	free_irq(dev->irq, dev);
disconnect_phy:
	phylink_disconnect_phy(np->phy.phylink);
	return res;
}

static int z87_close(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);

	cancel_work_sync(&np->reset_task);

	z87_hw_stop(dev);

	free_irq(dev->irq, dev);

	phylink_disconnect_phy(np->phy.phylink);

	return 0;
}

static int z87_start_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	dma_addr_t dma_hndler = 0;
	unsigned int tx_idx = 0;

	spin_lock_bh(&np->tx_lock);

	if (unlikely(test_bit(__Z87_DOWN, &np->state))) {
		netif_stop_queue(dev);
		spin_unlock_bh(&np->tx_lock);
		return NETDEV_TX_BUSY;
	}

	if (unlikely(np->cur_tx - np->dty_tx >= Z087_TBD_NUM)) {
		netdev_warn(dev, "tx ring full, stopping queue\n");
		netif_stop_queue(dev);
		spin_unlock_bh(&np->tx_lock);
		return NETDEV_TX_BUSY;
	}

	tx_idx = np->cur_tx & (Z087_TBD_NUM - 1);

	if (unlikely(skb->len > Z087_ETHBUF_SIZE)) {
		netdev_warn(dev, "tx frame too long (%d bytes)\n", skb->len);
		goto drop;
	}

	if (skb_put_padto(skb, ETH_ZLEN))
		goto unlock;

	dma_hndler = dma_map_single(np->dma_dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(np->dma_dev, dma_hndler))) {
		netdev_err(dev, "DMA mapping error for tx buffer %d\n", tx_idx);
		goto drop;
	}

	z87_tbd_set_addr(np, tx_idx, dma_hndler);
	z87_tbd_set_len(np, tx_idx, skb->len);

	skb_tx_timestamp(skb);

	z87_tx_doorbell(dev, tx_idx);

	/* Update net statistics */
	dev_sw_netstats_tx_add(dev, 1, skb->len);

	np->tx_bd[tx_idx].skb = skb;
	np->tx_bd[tx_idx].dma = dma_hndler;

	netdev_sent_queue(dev, skb->len);

	np->cur_tx++;

	/* congestion: is tx ring full now? */
	if (unlikely(np->cur_tx - np->dty_tx >= Z087_TBD_NUM))
		netif_stop_queue(dev);

	spin_unlock_bh(&np->tx_lock);

	return NETDEV_TX_OK;

drop:
	dev_kfree_skb_any(skb);
unlock:
	DEV_STATS_INC(dev, tx_dropped);
	spin_unlock_bh(&np->tx_lock);
	return NETDEV_TX_OK;
}

static int z87_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{
	switch (cmd) {
	case SIOCGMIIPHY:
	case SIOCGMIIREG:
	case SIOCSMIIREG:
		return z87_phy_ioctl(dev, ifr, cmd);
	default:
		break;
	}

	return -EOPNOTSUPP;
}

static const struct net_device_ops z87_netdev_ops = {
	.ndo_open		= z87_open,
	.ndo_stop		= z87_close,
	.ndo_start_xmit		= z87_start_xmit,
	.ndo_eth_ioctl		= z87_ioctl,
	.ndo_tx_timeout		= z87_tx_timeout,
	.ndo_set_rx_mode	= z87_set_rx_mode,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_set_mac_address	= z87_set_mac_address,
	.ndo_get_stats64	= dev_get_tstats64,
};

static void z87_load_mac_addr(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	u8 mac[ETH_ALEN] = {0, 0, 0, 0, 0, 0};
	struct sockaddr addr;
	int res;

	z87_load_mac(dev, mac);

	if (is_valid_ether_addr(mac)) {
		memcpy(addr.sa_data, mac, ETH_ALEN);
		goto end;
	}

	res = z87_i2c_load_mac_from_eeprom(np->i2c, mac);
	if (!res && is_valid_ether_addr(mac)) {
		memcpy(addr.sa_data, mac, ETH_ALEN);
		goto end;
	}

	eth_hw_addr_random(dev);
	memcpy(addr.sa_data, dev->dev_addr, ETH_ALEN);
end:
	z87_set_mac_address(dev, &addr);
}

static int z87_probe(struct mcb_device *mdev,
		     const struct mcb_device_id *id)
{
	struct net_device *dev = NULL;
	struct z87_private *np = NULL;
	void *mem_virt_dma = NULL;
	dma_addr_t mem_hw_dma;
	struct resource *mem;
	int res = -ENXIO;

	mem = mcb_request_mem(mdev, dev_name(&mdev->dev));
	if (IS_ERR(mem))
		return PTR_ERR(mem);

	dev = devm_alloc_etherdev(&mdev->dev, sizeof(struct z87_private));
	if (!dev) {
		res = -ENOMEM;
		goto err_mem;
	}

	dev->tstats = devm_netdev_alloc_pcpu_stats(&mdev->dev, struct pcpu_sw_netstats);
	if (!dev->tstats) {
		res = -ENOMEM;
		goto err_mem;
	}

	if (dma_set_mask_and_coherent(mdev->dma_dev, DMA_BIT_MASK(32))) {
		netdev_err(dev, "can't set 32bit DMA mask, aborting\n");
		res = -ENOMEM;
		goto err_mem;
	}

	dev->base_addr = (unsigned long)devm_ioremap(&mdev->dev, mem->start, Z087_CFGREG_SIZE);
	if (!dev->base_addr) {
		res = -ENOMEM;
		goto err_mem;
	}

	dev->irq = mcb_get_irq(mdev);

	SET_NETDEV_DEV(dev, &mdev->dev);

	dev->netdev_ops = &z87_netdev_ops;
	dev->ethtool_ops = &men_z87_ethtool_ops;
	dev->min_mtu = ETH_MIN_MTU;
	dev->max_mtu = ETH_DATA_LEN;

	np = netdev_priv(dev);
	np->parent = &mdev->dev;
	np->mem = mem;
	np->dma_dev = mdev->dma_dev;

	raw_spin_lock_init(&np->lock);
	spin_lock_init(&np->tx_lock);
	set_bit(__Z87_DOWN, &np->state);

	/* Ensure core is in a quiescent state and IRQs disabled from the start */
	z87_disable_irqs(dev, Z087_IRQ_ALL);
	z87_write32(dev, Z087_REG_INT_SRC, 0x7f);

	res = z87_core_reset(dev);
	if (res < 0) {
		netdev_err(dev, "unable to perform core reset on probe: %d\n", res);
		goto err_mem;
	}

	mcb_set_drvdata(mdev, dev);

	netif_napi_add(dev, &np->napi, z87_poll);

	np->dev = dev;

	/* set the default features for the Z87 device */
	np->features = OETH_MODER_IFG | OETH_MODER_EXDFREN | OETH_MODER_CRCEN |
		       OETH_MODER_BRO | OETH_MODER_PAD | OETH_MODER_RECSMALL;

	np->phy.hf_supported = z87_read32(dev, Z087_REG_MODER) & OETH_MODER_HD_AVAL;

	np->msg_enable = netif_msg_init(-1, Z87_DEF_MSG_ENABLE);

	/*
	 * get a coherent DMAable memory region for the BDs to have
	 * the 64 Rx/Tx BD static in sync with IP core
	 */
	mem_virt_dma = dma_alloc_coherent(mdev->dma_dev,
					  Z087_BD_AREA_SIZE, &mem_hw_dma, GFP_KERNEL);
	if (!mem_virt_dma) {
		res = -ENOMEM;
		goto err_napi;
	}

	/* store for dma_free_coherent at module remove */
	np->bd_base = (unsigned long)mem_virt_dma;
	np->rx_desc = (struct z87_desc *)np->bd_base;
	np->tx_desc = np->rx_desc + Z087_RBD_NUM;
	np->bd_hw = mem_hw_dma;

	/* clean BD Area */
	memset((void *)np->bd_base, 0, Z087_BD_AREA_SIZE);

	/* force new interrupt behavior */
	z87_write32(dev, Z087_REG_COREREV,
		    z87_read32(dev, Z087_REG_COREREV) | REG_COREREV_IRQNEWEN);

	if (!(z87_read32(dev, Z087_REG_COREREV)
		  & REG_COREREV_IRQNEWEN)) {
		netdev_warn(dev, "%s: Couldn't set to new IRQ behavior\n", __func__);
	}

	/* init the process context work queue function to restart Z87 */
	INIT_WORK(&np->reset_task, z87_reset_task);

	/* Initialize i2c core */
	np->i2c = z87_i2c_alloc(&mdev->dev, dev->base_addr);
	if (IS_ERR(np->i2c)) {
		res = PTR_ERR(np->i2c);
		goto err_dma;
	}

	z87_load_mac_addr(dev);

	res = z87_phy_register_mdio(dev);
	if (res < 0) {
		netdev_err(dev, "Unable to register MDIO bus\n");
		goto err_i2c;
	}

	res = z87_phy_register(dev);
	if (res < 0) {
		netdev_err(dev, "Unable to register PHY\n");
		goto err_unregister_mdio;
	}

	res = z87_dev_register(dev);
	if (res < 0) {
		netdev_err(dev, "Unable to register netdev\n");
		goto err_phy_unregister;
	}

	netdev_info(dev, "MEN 16Z087 10/100 Ethernet controller (%pM)\n", dev->dev_addr);

	return 0;

err_phy_unregister:
	z87_phy_unregister(dev);
err_unregister_mdio:
	z87_phy_unregister_mdio(dev);
err_i2c:
	z87_i2c_free(np->i2c);
err_dma:
	dma_free_coherent(mdev->dma_dev, Z087_BD_AREA_SIZE, (void *)np->bd_base, np->bd_hw);
err_napi:
	netif_napi_del(&np->napi);
err_mem:
	mcb_set_drvdata(mdev, NULL);
	mcb_release_mem(mem);

	return res;
}

static void z87_remove(struct mcb_device *mdev)
{
	struct net_device *dev = mcb_get_drvdata(mdev);
	struct z87_private *np = netdev_priv(dev);

	/* disable reset task first */
	cancel_work_sync(&np->reset_task);
	unregister_netdev(dev);
	z87_phy_unregister(dev);
	z87_phy_unregister_mdio(dev);
	netif_napi_del(&np->napi);
	z87_i2c_free(np->i2c);
	mcb_set_drvdata(mdev, NULL);

	if (z87_hw_recover(dev) < 0) {
		/*
		 * The reset could not be confirmed and no hardware reset
		 * mechanism is available through MCB. DMA may still be active,
		 * so intentionally leak the DMA allocations until reboot.
		 * Release the MMIO reservation so a later probe can retry
		 * quiescing the core before allocating new DMA memory.
		 */
		dev_err(&mdev->dev, "Hardware still not idle, leaking DMA buffers\n");
	} else {
		dma_free_coherent(mdev->dma_dev, Z087_BD_AREA_SIZE,
				  (void *)np->bd_base, np->bd_hw);
	}

	mcb_release_mem(np->mem);
}

static void z87_shutdown(struct mcb_device *mdev)
{
	struct net_device *dev = mcb_get_drvdata(mdev);
	struct z87_private *np = netdev_priv(dev);

	cancel_work_sync(&np->reset_task);

	rtnl_lock();
	netif_device_detach(dev);
	dev_close(dev);
	if (z87_hw_recover(dev) < 0)
		netdev_err(dev, "Hardware still not idle at shutdown, retaining DMA buffers\n");
	rtnl_unlock();
}

static const struct mcb_device_id men_z87_ids[] = {
	{ .device = MEN_ETH_ID_Z087 },
	{ }
};
MODULE_DEVICE_TABLE(mcb, men_z87_ids);

static struct mcb_driver mcb_driver = {
	.driver = {
		.name = "z087-eth",
	},
	.probe = z87_probe,
	.remove = z87_remove,
	.shutdown = z87_shutdown,
	.id_table = men_z87_ids,
};
module_mcb_driver(mcb_driver);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("duagon Ethernet IP Core driver");
MODULE_AUTHOR("Thomas Schnuerer");
MODULE_AUTHOR("Javier Rodriguez");
MODULE_IMPORT_NS("MCB");
