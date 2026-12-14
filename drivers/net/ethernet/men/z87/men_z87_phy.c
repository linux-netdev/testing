// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#include <linux/mii.h>
#include "men_z87_main.h"
#include "men_z87_hw.h"
#include "men_z87_phy.h"

/* timeout to wait for reply from MII */
#define MII_ACCESS_TIMEOUT	10000

#define Z087_PHY_IDLE_POLL_US	10
#define Z087_PHY_IDLE_TOUT_US	10000

static int z87_wait_status_busy_change(struct net_device *dev)
{
	u32 miival;
	int res;

	res = read_poll_timeout_atomic(z87_read32, miival,
				       !(miival & OETH_MIISTATUS_BUSY),
				       Z087_PHY_IDLE_POLL_US, Z087_PHY_IDLE_TOUT_US,
				       false, dev, Z087_REG_MIISTATUS);
	if (res) {
		netdev_err(dev, "*** MII Read timeout!\n");
		return -ETIMEDOUT;
	}

	return 0;
}

static int z87_mdio_read(struct mii_bus *bus, int addr, int regnum)
{
	struct net_device *dev = bus->priv;
	int res;

	/* wait until a previous BUSY disappears */
	res = z87_wait_status_busy_change(dev);
	if (res < 0)
		goto mdio_read_out;

	/*
	 * set up combined PHY and Register within Phy,
	 * then kick off read cmd
	 */
	z87_write32(dev, Z087_REG_MIIADR, (regnum & 0xff) << 8 | addr);
	z87_write32(dev, Z087_REG_MIICMD, OETH_MIICMD_RSTAT);

	/* wait until the PHY finished */
	res = z87_wait_status_busy_change(dev);
	if (res < 0)
		goto mdio_read_out;

	/* fetch read Value from MIIRX_DATA */
	res = z87_read32(dev, Z087_REG_MIIRX_DATA);

mdio_read_out:
	return res;
}

static int z87_mdio_write(struct mii_bus *bus, int addr, int regnum, u16 val)
{
	struct net_device *dev = bus->priv;
	int res;

	/* wait until a previous BUSY disappears */
	res = z87_wait_status_busy_change(dev);
	if (res < 0)
		goto mdio_write_out;

	z87_write32(dev, Z087_REG_MIIADR, (regnum & 0xff) << 8 | addr);
	z87_write32(dev, Z087_REG_MIITX_DATA, val);
	z87_write32(dev, Z087_REG_MIICMD, OETH_MIICMD_WCTRLDATA);

	/* wait until a previous BUSY disappears */
	res = z87_wait_status_busy_change(dev);

mdio_write_out:
	return res;
}

static struct z87_private *z87_config_to_priv(struct phylink_config *config)
{
	return container_of(config, struct z87_private, phy.phylink_config);
}

static void z87_mac_config(struct phylink_config *config, unsigned int mode,
			   const struct phylink_link_state *state)
{
}

static void z87_mac_link_up(struct phylink_config *config,
			    struct phy_device *phy, unsigned int mode,
			    phy_interface_t interface, int speed, int duplex,
			    bool tx_pause, bool rx_pause)
{
	struct z87_private *np = z87_config_to_priv(config);
	struct net_device *dev = np->dev;
	unsigned long flags;

	raw_spin_lock_irqsave(&np->lock, flags);
	if (duplex == DUPLEX_FULL)
		z87_set_mode_flags(dev, OETH_MODER_FULLD);
	else
		z87_clear_mode_flags(dev, OETH_MODER_FULLD);
	raw_spin_unlock_irqrestore(&np->lock, flags);

	spin_lock_bh(&np->tx_lock);
	if (!test_bit(__Z87_DOWN, &np->state))
		netif_wake_queue(dev);
	spin_unlock_bh(&np->tx_lock);
}

static void z87_mac_link_down(struct phylink_config *config, unsigned int mode,
			      phy_interface_t interface)
{
	struct z87_private *np = z87_config_to_priv(config);

	netif_stop_queue(np->dev);
}

static const struct phylink_mac_ops z87_phylink_mac_ops = {
	.mac_config	= z87_mac_config,
	.mac_link_up	= z87_mac_link_up,
	.mac_link_down	= z87_mac_link_down,
};

int z87_phy_register_mdio(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	struct mii_bus *bus;
	int ret;

	bus = mdiobus_alloc();
	if (!bus)
		return -ENOMEM;

	bus->name = "men-z87-mdio";
	bus->read = z87_mdio_read;
	bus->write = z87_mdio_write;
	bus->parent = np->parent;
	bus->priv = dev;

	snprintf(bus->id, MII_BUS_ID_SIZE, "phy-%s", dev_name(np->parent));

	ret = mdiobus_register(bus);
	if (ret) {
		mdiobus_free(bus);
		return ret;
	}

	np->phy.mdiobus = bus;

	return 0;
}

int z87_phy_unregister_mdio(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);

	mdiobus_unregister(np->phy.mdiobus);
	mdiobus_free(np->phy.mdiobus);
	np->phy.mdiobus = NULL;

	return 0;
}

int z87_phy_register(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);
	struct phylink_config *config;
	struct phylink *phylink;
	struct phy_device *phydev;

	phydev = phy_find_first(np->phy.mdiobus);
	if (!phydev) {
		netdev_err(dev, "no PHY found on MDIO bus\n");
		return -ENODEV;
	}

	/*
	 * Address 0 may be a broadcast alias of the PHY, which its driver can
	 * disable at attach time. Prefer the PHY's own address when present.
	 */
	if (phydev->mdio.addr == 0) {
		struct phy_device *next = phy_find_next(np->phy.mdiobus, phydev);

		if (next)
			phydev = next;
	}

	config = &np->phy.phylink_config;
	config->dev = &dev->dev;
	config->type = PHYLINK_NETDEV;
	config->mac_capabilities = MAC_10FD | MAC_100FD;
	if (np->phy.hf_supported)
		config->mac_capabilities |= MAC_10HD | MAC_100HD;
	__set_bit(PHY_INTERFACE_MODE_MII, config->supported_interfaces);

	phylink = phylink_create(config, NULL, PHY_INTERFACE_MODE_MII,
				 &z87_phylink_mac_ops);
	if (IS_ERR(phylink))
		return PTR_ERR(phylink);

	np->phy.phydev = phydev;
	np->phy.phylink = phylink;

	return 0;
}

void z87_phy_unregister(struct net_device *dev)
{
	struct z87_private *np = netdev_priv(dev);

	phylink_destroy(np->phy.phylink);
	np->phy.phylink = NULL;
	np->phy.phydev = NULL;
}

int z87_phy_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{
	struct z87_private *np = netdev_priv(dev);

	return phylink_mii_ioctl(np->phy.phylink, ifr, cmd);
}
