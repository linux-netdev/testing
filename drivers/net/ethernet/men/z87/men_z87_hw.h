/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#ifndef _MEN_Z87_HW_H_
#define _MEN_Z87_HW_H_

#include <linux/io.h>
#include <linux/netdevice.h>
#include <linux/bitfield.h>

#include "men_z87_regs.h"
#include "men_z87_main.h"

#define Z087_TBD_FLAGS_MASK   GENMASK(15, 0)
#define Z087_TBD_LEN_MASK     GENMASK(31, 16)
#define Z087_TBD_LEN_SHIFT    16

static inline u32 z87_mmio_read32(unsigned long base, u32 reg)
{
	return readl((void __iomem *)(base + reg));
}

static inline void z87_mmio_write32(unsigned long base, u32 reg, u32 val)
{
	writel(val, (void __iomem *)(base + reg));
}

static inline u32 z87_read32(const struct net_device *dev, u32 reg)
{
	return z87_mmio_read32(dev->base_addr, reg);
}

static inline void z87_write32(const struct net_device *dev, u32 reg, u32 val)
{
	z87_mmio_write32(dev->base_addr, reg, val);
}

static inline void z87_set_mode_flags(const struct net_device *dev, u32 flags)
{
	z87_write32(dev, Z087_REG_MODER,
		    z87_read32(dev, Z087_REG_MODER) | flags);
}

static inline void z87_clear_mode_flags(const struct net_device *dev, u32 flags)
{
	z87_write32(dev, Z087_REG_MODER,
		    z87_read32(dev, Z087_REG_MODER) & ~flags);
}

static inline void z87_enable_irqs(const struct net_device *dev, u32 mask)
{
	z87_write32(dev, Z087_REG_INT_MASK,
		    z87_read32(dev, Z087_REG_INT_MASK) | mask);
}

static inline void z87_disable_irqs(const struct net_device *dev, u32 mask)
{
	z87_write32(dev, Z087_REG_INT_MASK,
		    z87_read32(dev, Z087_REG_INT_MASK) & ~mask);
}

/* Generic BD accessors */

static inline void z87_bd_set_addr(const struct z87_private *np, struct z87_desc *desc, u32 addr)
{
	WRITE_ONCE(desc->addr, cpu_to_le32(addr));
}

static inline u32 z87_bd_get_addr(const struct z87_private *np, struct z87_desc *desc)
{
	return le32_to_cpu(READ_ONCE(desc->addr));
}

static inline void z87_bd_set_flags(const struct z87_private *np, struct z87_desc *desc, u16 f)
{
	u32 flags = le32_to_cpu(READ_ONCE(desc->flags));

	flags |= FIELD_PREP(Z087_TBD_FLAGS_MASK, f);

	WRITE_ONCE(desc->flags, cpu_to_le32(flags));
}

static inline u16 z87_bd_get_flags(const struct z87_private *np, struct z87_desc *desc, u16 f)
{
	u32 flags = le32_to_cpu(READ_ONCE(desc->flags));

	return FIELD_GET(Z087_TBD_FLAGS_MASK, flags) & f;
}

static inline void z87_bd_clear_flags(const struct z87_private *np, struct z87_desc *desc, u16 f)
{
	u32 flags = le32_to_cpu(READ_ONCE(desc->flags));

	flags &= ~FIELD_PREP(Z087_TBD_FLAGS_MASK, f);

	WRITE_ONCE(desc->flags, cpu_to_le32(flags));
}

static inline void z87_bd_set_len(const struct z87_private *np, struct z87_desc *desc, u16 l)
{
	u32 len = le32_to_cpu(READ_ONCE(desc->flags));

	len &= ~Z087_TBD_LEN_MASK;
	len |= FIELD_PREP(Z087_TBD_LEN_MASK, l);

	WRITE_ONCE(desc->flags, cpu_to_le32(len));
}

static inline u16 z87_bd_get_len(const struct z87_private *np, struct z87_desc *desc)
{
	u32 len = le32_to_cpu(READ_ONCE(desc->flags));

	return FIELD_GET(Z087_TBD_LEN_MASK, len);
}

static inline void z87_bd_clear_len(const struct z87_private *np, struct z87_desc *desc)
{
	u32 len = le32_to_cpu(READ_ONCE(desc->flags));

	len &= ~Z087_TBD_LEN_MASK;

	WRITE_ONCE(desc->flags, cpu_to_le32(len));
}

/* BD offset helpers */
static inline struct z87_desc *z87_tbd_base(const struct z87_private *np, u32 n)
{
	return np->tx_desc + n;
}

static inline struct z87_desc *z87_rbd_base(const struct z87_private *np, u32 n)
{
	return np->rx_desc + n;
}

/* TBD accessors */
static inline void z87_tbd_set_addr(const struct z87_private *np, u32 n, u32 addr)
{
	z87_bd_set_addr(np, z87_tbd_base(np, n), addr);
}

static inline u32 z87_tbd_get_addr(const struct z87_private *np, u32 n)
{
	return z87_bd_get_addr(np, z87_tbd_base(np, n));
}

static inline void z87_tbd_set_flags(const struct z87_private *np, u32 n, u16 f)
{
	z87_bd_set_flags(np, z87_tbd_base(np, n), f);
}

static inline void z87_tbd_clear_flags(const struct z87_private *np, u32 n, u16 f)
{
	z87_bd_clear_flags(np, z87_tbd_base(np, n), f);
}

static inline u16 z87_tbd_get_flags(const struct z87_private *np, u32 n, u16 f)
{
	return z87_bd_get_flags(np, z87_tbd_base(np, n), f);
}

static inline void z87_tbd_set_len(const struct z87_private *np, u32 n, u16 l)
{
	z87_bd_set_len(np, z87_tbd_base(np, n), l);
}

static inline u16 z87_tbd_get_len(const struct z87_private *np, u32 n)
{
	return z87_bd_get_len(np, z87_tbd_base(np, n));
}

/* RBD accessors */
static inline void z87_rbd_set_addr(const struct z87_private *np, u32 n, u32 addr)
{
	z87_bd_set_addr(np, z87_rbd_base(np, n), addr);
}

static inline u32 z87_rbd_get_addr(const struct z87_private *np, u32 n)
{
	return z87_bd_get_addr(np, z87_rbd_base(np, n));
}

static inline void z87_rbd_set_flags(const struct z87_private *np, u32 n, u16 f)
{
	z87_bd_set_flags(np, z87_rbd_base(np, n), f);
}

static inline void z87_rbd_clear_flags(const struct z87_private *np, u32 n, u16 f)
{
	z87_bd_clear_flags(np, z87_rbd_base(np, n), f);
}

static inline u16 z87_rbd_get_flags(const struct z87_private *np, u32 n, u16 f)
{
	return z87_bd_get_flags(np, z87_rbd_base(np, n), f);
}

static inline u16 z87_rbd_get_len(const struct z87_private *np, u32 n)
{
	return z87_bd_get_len(np, z87_rbd_base(np, n));
}

static inline void z87_rbd_clear_len(const struct z87_private *np, u32 n)
{
	z87_bd_set_len(np, z87_rbd_base(np, n), 0);
}

static inline bool z87_rbd_is_empty(const struct z87_private *np, u32 n)
{
	return z87_rbd_get_flags(np, n, OETH_RX_BD_EMPTY) != 0;
}

#endif /* _MEN_Z87_HW_H_ */
