/* SPDX-License-Identifier: GPL-2.0-only */
/* men_z87_main.h: MEN Z087 ethernet driver.
 *
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#ifndef _MEN_Z87_MAIN_
#define _MEN_Z87_MAIN_

#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/skbuff.h>
#include <linux/mii.h>
#include <linux/phy.h>
#include <linux/phylink.h>
#include <linux/i2c.h>
#include <linux/bits.h>
#include <linux/bitops.h>
#include <linux/i2c-algo-bit.h>

/* BDDEF Buffer Descriptor defines
 * Buffer Descriptor defines. ETH MAC can maintain up to 128 BDs in total.
 * (0x80) BD location = base + 0x400 - base + 0x7ff ( =0x400 )
 */
#define Z087_TBD_NUM		0x40		/* default number of TBDs */
#define Z087_RBD_NUM		0x40		/* Z087_TBD_NUM make both equal	*/

enum z87_state {
	__Z87_DOWN,	/* block TX and NAPI IRQ rearming while down */
	__Z87_HW_DEAD,	/* core failed to idle, DMA buffers retained */
};

/*
 * TX/RX Buffer Descriptors
 * located between z87_base+0x400 and z87_base+0x800
 */
struct z87_bd {
	void *addr;		/* pointer to buffer (cpu addr) */
	dma_addr_t dma;		/* dma handle from dma_map_single or dma_alloc_coherent */
	struct sk_buff *skb;	/* pointer to skb for this BD */
};

/*
 * z87_i2c: structure for i2c core
 */
struct z87_i2c {
	unsigned long base_addr;
	struct i2c_adapter adapter;
	struct i2c_algo_bit_data algo_bit;
	unsigned int i2c_bug;
};

/*
 * z87_desc: structure for a single buffer descriptor used by the hardware.
 * They are located between z87_base+0x400 and z87_base+0x800.
 * This structure represents a single buffer descriptor used by the Z87 hardware.
 * It contains the flags and the address of the buffer associated with this descriptor.
 * It is used by the driver to manage the transmission and reception of network packets.
 */
struct z87_desc {
	__le32 flags;	/* flags for the buffer descriptor */
	__le32 addr;	/* address of the buffer */
};

#define Z087_BD_AREA_SIZE	((Z087_TBD_NUM + Z087_RBD_NUM) * sizeof(struct z87_desc))

struct z87_phy {
	struct mii_bus *mdiobus;
	struct phy_device *phydev;
	struct phylink *phylink;
	struct phylink_config phylink_config;
	bool hf_supported;		/* half/full duplex capability */
};

/*
 * z087_private: main data struct for the driver
 */
struct z87_private {
	u32 cur_rx;				/* current position of the Rx Bd */
	u32 cur_tx;				/* next Tx BD to be filled */
	u32 dty_tx;				/* oldest dirty Tx BD */
	unsigned long bd_base;			/* start address of BDs in RAM */
	dma_addr_t bd_hw;			/* DMA address of BDs in RAM */
	u32 features;				/* feature flags for the driver */
	struct work_struct reset_task;		/* process context resetting (ndo_tx_timeout) */
	struct z87_bd tx_bd[Z087_TBD_NUM];	/* Tx Buffer Descriptor address */
	struct z87_bd rx_bd[Z087_RBD_NUM];	/* Rx Buffer Descriptor address */
	struct z87_desc *tx_desc;		/* pointer to Tx descriptors */
	struct z87_desc *rx_desc;		/* pointer to Rx descriptors */
	raw_spinlock_t lock;			/* main lock, taken in hardirq */
	spinlock_t tx_lock;			/* lock for TX */
	struct device *dma_dev;			/* the device we belong to */
	struct device *parent;			/* parent device */
	struct z87_phy phy;			/* PHY device information */
	u32 msg_enable;				/* debug message level */
	struct napi_struct napi;		/* NAPI struct */
	struct net_device *dev;			/* net device */
	struct z87_i2c *i2c;			/* i2c private data */
	struct resource *mem;			/* memory resource */
	unsigned long state;
};

extern const struct ethtool_ops men_z87_ethtool_ops;

#endif /* _MEN_Z87_MAIN_ */
