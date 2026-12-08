/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2021-2026, Shanghai Yunsilicon Technology Co., Ltd.
 * All rights reserved.
 */

#ifndef __XSC_ETH_COMMON_H
#define __XSC_ETH_COMMON_H

#include <linux/netdevice.h>
#include <linux/if_vlan.h>

#define XSC_SW2HW_MTU(mtu)	((mtu) + ETH_HLEN + VLAN_HLEN * 2 + ETH_FCS_LEN)
#define XSC_ETH_RX_MAX_HEAD_ROOM	256
#define XSC_SW2HW_RX_PKT_LEN(mtu)	\
	((mtu) + ETH_HLEN + XSC_ETH_RX_MAX_HEAD_ROOM)

enum xsc_port_status {
	XSC_PORT_DOWN      = 0,
	XSC_PORT_UP        = 1,
};

struct xsc_eth_params {
	u32	mtu;
	u32	sq_size;
	u32	rq_size;
};

#endif
