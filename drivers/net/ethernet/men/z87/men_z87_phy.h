/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#ifndef _MEN_Z87_PHY_
#define _MEN_Z87_PHY_

int z87_phy_register_mdio(struct net_device *dev);
int z87_phy_unregister_mdio(struct net_device *dev);
int z87_phy_register(struct net_device *dev);
void z87_phy_unregister(struct net_device *dev);
int z87_phy_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd);

#endif /* _MEN_Z87_PHY_ */
