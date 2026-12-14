/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#ifndef _MEN_Z87_ETH_I2C_
#define _MEN_Z87_ETH_I2C_

#include <linux/types.h>

struct z87_i2c *z87_i2c_alloc(struct device *dev, unsigned long addr);
void z87_i2c_free(struct z87_i2c *priv_data);
int z87_i2c_load_mac_from_eeprom(struct z87_i2c *i2c, u8 *mac);

#endif //_MEN_Z87_ETH_I2C_
