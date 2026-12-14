// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#include <linux/i2c.h>
#include <linux/pci.h>
#include <linux/bitops.h>

#include "men_z87_main.h"
#include "men_z87_hw.h"
#include "men_z87_i2c.h"

#define BRDID_EE_I2C_ADDR	0x57	/* CPU EEPROM I2C address */
#define BRDID_EE_NAME_OFFSET	9	/* board name offset in ID EEPROM */
#define BRDID_EE_MAC_OFFSET	0x90	/* begin of MAC(s) in Board ID EEPROM */
#define MAC_EE_MAGIC_NUM	0xB0	/* MAC EEPROM MAGIC number */
#define MAC_EE_BUF_SIZE		7	/* MAC EEPROM buffer size (6 + 1 for MAGIC Number) */
#define MAC_EE_I2C_ADDR		0x50	/* Device MAC EEPROM I2C address */
#define MAC_EE_ADDR_OFFSET	0x00	/* Device MAC EEPROM I2C address offset */
#define MAC_ADDR_SIZE		6	/* MAC address size (in bytes) */
#define ID_EE_NAME_LEN		6	/* length of name in ID EEPROM */

#define SMB_REG_SCL		0x01
#define SMB_REG_SDA		0x02
#define MAC_EE_LEGACY_PARITY	0x00

static void z87_set_sda(void *i2c_priv, int pinval)
{
	struct z87_i2c *i2c = i2c_priv;
	unsigned int tmp;

	tmp = z87_mmio_read32(i2c->base_addr, Z087_REG_SMBCTRL);

	if (pinval)
		tmp |= SMB_REG_SDA;
	else
		tmp &= ~SMB_REG_SDA;

	z87_mmio_write32(i2c->base_addr, Z087_REG_SMBCTRL, tmp);
}

static int z87_get_sda(void *i2c_priv)
{
	struct z87_i2c *i2c = i2c_priv;
	unsigned int tmp = 0;

	/* Read SDA */
	tmp = z87_mmio_read32(i2c->base_addr, Z087_REG_SMBCTRL);

	return (tmp & SMB_REG_SDA) ? 1 : 0;
}

static void z87_set_scl(void *i2c_priv, int pinval)
{
	struct z87_i2c *i2c = i2c_priv;
	unsigned int tmp;

	tmp = z87_mmio_read32(i2c->base_addr, Z087_REG_SMBCTRL);

	if (pinval)
		tmp |= SMB_REG_SCL;
	else
		tmp &= ~SMB_REG_SCL;

	z87_mmio_write32(i2c->base_addr, Z087_REG_SMBCTRL, tmp);

	/**
	 * Seems to be a bug on certain hardware while trying to read
	 * the byte on i2c_inb() placed on i2c_algo_bit.c
	 *
	 * The solution found on other driver also works here and
	 * consists on moving SDA line to high after the transition
	 * of SCL from high to low immediately. This only happens during
	 * the bit reading cycle.
	 *
	 * The workaround:
	 * drivers/media/pci/pluto2/pluto2.c#L171
	 */
	if (pinval && i2c->i2c_bug == 0) {
		i2c->i2c_bug = 1;
	} else {
		if (!pinval && i2c->i2c_bug == 1)
			z87_set_sda(i2c, 1);

		i2c->i2c_bug = 0;
	}
}

static int z87_get_scl(void *i2c_priv)
{
	struct z87_i2c *i2c = i2c_priv;
	unsigned int tmp = 0;

	/* Read SCL */
	tmp = z87_mmio_read32(i2c->base_addr, Z087_REG_SMBCTRL);

	return (tmp & SMB_REG_SCL) ? 1 : 0;
}

static u8 z87_calc_mac_parity(u8 *ptr)
{
	u32 len = ETH_ALEN;
	u8 parity = 0xF;

	while (len--) {
		parity ^= (*ptr >> 4);
		parity ^= (*ptr & 0xf);
		ptr++;
	}

	return parity;
}

struct z87_i2c *z87_i2c_alloc(struct device *dev, unsigned long addr)
{
	struct z87_i2c *i2c;
	int ret;

	i2c = kzalloc_obj(struct z87_i2c);

	if (!i2c)
		return ERR_PTR(-ENOMEM);

	// Initialize z87_i2c stuff
	i2c->base_addr = addr;
	i2c->i2c_bug = 0;

	// Prepare i2c adapter
	i2c->adapter.owner = THIS_MODULE;
	i2c->adapter.dev.parent = dev;
	i2c->adapter.algo_data = &i2c->algo_bit;
	snprintf(i2c->adapter.name, sizeof(i2c->adapter.name),
		 "I2C adapter at %s", dev_name(dev));

	// Prepare i2c bit-banging functions, parameters and private data.
	i2c->algo_bit.setsda = z87_set_sda;
	i2c->algo_bit.setscl = z87_set_scl;
	i2c->algo_bit.getsda = z87_get_sda;
	i2c->algo_bit.getscl = z87_get_scl;
	i2c->algo_bit.udelay = 10; /* Recommended for SMBus */
	i2c->algo_bit.timeout = usecs_to_jiffies(1000);
	i2c->algo_bit.data = i2c;

	i2c_set_adapdata(&i2c->adapter, i2c);

	ret = i2c_bit_add_bus(&i2c->adapter);
	if (ret < 0) {
		dev_err(dev, "unable to create i2c adapter error: %d\n", ret);
		goto end_free;
	}

	return i2c;

end_free:
	kfree(i2c);
	return ERR_PTR(ret);
}

void z87_i2c_free(struct z87_i2c *priv_data)
{
	struct z87_i2c *i2c = priv_data;

	i2c_del_adapter(&i2c->adapter);
	kfree(i2c);
}

int z87_i2c_load_mac_from_eeprom(struct z87_i2c *i2c, u8 *mac)
{
	u8 msgbuf[MAC_EE_BUF_SIZE] = {0};
	bool legacy_parity = false;
	struct i2c_msg i2cmes[2];
	u8 parity;
	int res;

	if (!i2c || !mac)
		return -EINVAL;

	msgbuf[0] = MAC_EE_ADDR_OFFSET;

	// Write offset in the EEPROM
	i2cmes[0].addr = MAC_EE_I2C_ADDR;
	i2cmes[0].buf = msgbuf;
	i2cmes[0].flags = 0;
	i2cmes[0].len = 1;

	// Read magic/parity + 6 Byte MAC
	i2cmes[1].addr = MAC_EE_I2C_ADDR;
	i2cmes[1].buf = msgbuf;
	i2cmes[1].flags = I2C_M_RD;
	i2cmes[1].len = MAC_EE_BUF_SIZE;

	res = i2c_transfer(&i2c->adapter, i2cmes, ARRAY_SIZE(i2cmes));
	if (res != ARRAY_SIZE(i2cmes)) {
		dev_err(&i2c->adapter.dev,
			"unable to load MAC address from EEPROM. result: %d\n", res);
		return -EIO;
	}

	dev_dbg(&i2c->adapter.dev,
		"Read from i2c. Magic [%02x] MAC [%02x:%02x:%02x:%02x:%02x:%02x]\n",
		msgbuf[0], msgbuf[1], msgbuf[2], msgbuf[3], msgbuf[4], msgbuf[5], msgbuf[6]);

	/*
	 * Check the data read is actually the MAC.
	 * So check in offset = 0 the magic number.
	 */
	if ((msgbuf[0] & 0xF0) != MAC_EE_MAGIC_NUM) {
		dev_err(&i2c->adapter.dev,
			"Incorrect magic number. expected: 0x%02X found: 0x%02X",
			MAC_EE_MAGIC_NUM, msgbuf[0] & 0xF0);
		return -EINVAL;
	}

	parity = z87_calc_mac_parity(((u8 *)msgbuf) + 1);
	if ((msgbuf[0] & 0x0F) != parity) {
		if ((msgbuf[0] & 0x0F) == MAC_EE_LEGACY_PARITY) {
			legacy_parity = true;
		} else {
			dev_err(&i2c->adapter.dev,
				"Incorrect MAC parity. expected: 0x%01x found: 0x%01x\n",
				parity, msgbuf[0] & 0x0F);
			return -EINVAL;
		}
	}

	/* Accept legacy parity without rewriting EEPROM; the caller validates the MAC. */
	memcpy(mac, ((u8 *)msgbuf) + 1, MAC_ADDR_SIZE);

	return 0;
}
