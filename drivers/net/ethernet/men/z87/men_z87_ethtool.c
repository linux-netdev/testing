// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#include <linux/ethtool.h>

#include "men_z87_main.h"

static void z87_ethtool_get_drvinfo(struct net_device *dev,
				    struct ethtool_drvinfo *info)
{
	strscpy(info->driver, KBUILD_MODNAME, sizeof(info->driver));
}

static u32 z87_ethtool_get_msglevel(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);

	return READ_ONCE(np->msg_enable);
}

static void z87_ethtool_set_msglevel(struct net_device *dev, u32 v)
{
	struct z87_private *np = netdev_priv(dev);

	WRITE_ONCE(np->msg_enable, v);
}

static int z87_get_link_ksettings(struct net_device *dev,
				  struct ethtool_link_ksettings *cmd)
{
	struct z87_private *np = netdev_priv(dev);

	return phylink_ethtool_ksettings_get(np->phy.phylink, cmd);
}

static int z87_set_link_ksettings(struct net_device *dev,
				  const struct ethtool_link_ksettings *cmd)
{
	struct z87_private *np = netdev_priv(dev);

	return phylink_ethtool_ksettings_set(np->phy.phylink, cmd);
}

static int z87_nway_reset(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);

	return phylink_ethtool_nway_reset(np->phy.phylink);
}

const struct ethtool_ops men_z87_ethtool_ops = {
	.get_drvinfo		= z87_ethtool_get_drvinfo,
	.get_link_ksettings	= z87_get_link_ksettings,
	.set_link_ksettings	= z87_set_link_ksettings,
	.nway_reset		= z87_nway_reset,
	.get_link		= ethtool_op_get_link,
	.get_msglevel		= z87_ethtool_get_msglevel,
	.set_msglevel		= z87_ethtool_set_msglevel,
};
