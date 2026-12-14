/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 duagon Germany GmbH
 *
 * See MAINTAINERS file for support contact information.
 */

#ifndef _MEN_Z87_REGS_H_
#define _MEN_Z87_REGS_H_

#include <linux/bits.h>

/* Z087_REGISTERS */
#define Z087_REG_MODER		0x00	        /* Mode control */
#define Z087_REG_INT_SRC	0x04	        /* IRQ source */
#define Z087_REG_INT_MASK	0x08	        /* IRQ Masking */
#define Z087_REG_PACKLEN	0x18	        /* Packet Len (min/max) */
#define Z087_REG_COLLCONF	0x1c	        /* Collision/Retry Conf */
#define Z087_REG_CTRLMODER	0x24	        /* Control Module Mode */
#define Z087_REG_MIIMODER	0x28	        /* MII Mode Register */
#define Z087_REG_MIICMD		0x2c	        /* MII command */
#define Z087_REG_MIIADR		0x30	        /* MII Address */
#define Z087_REG_MIITX_DATA	0x34	        /* MII Transmit Data */
#define Z087_REG_MIIRX_DATA	0x38	        /* MII Receive Data */
#define Z087_REG_MIISTATUS	0x3c	        /* MII Status */
#define Z087_REG_MAC_ADDR0	0x40	        /* MAC Addr[0-3] */
#define Z087_REG_MAC_ADDR1	0x44	        /* MAC Addr[4-5] */
#define Z087_REG_HASH_ADDR0	0x48	        /* Hash Reg 0 */
#define Z087_REG_HASH_ADDR1	0x4c	        /* Hash Reg 1 */
#define Z087_REG_TXCTRL		0x50	        /* TX control */
#define Z087_REG_BDSTART	0x5c	        /* Startaddr of TxRx BDs */
#define Z087_REG_RXEMPTY0	0x60	        /* RxBD[31:0] empty Flag */
#define Z087_REG_RXEMPTY1	0x64	        /* RxBD[63:32]empty Flag */
#define Z087_REG_TXEMPTY0	0x68	        /* TxBD[31:0] empty Flag */
#define Z087_REG_TXEMPTY1	0x6c	        /* TxBD[63:32]empty Flag */
#define Z087_REG_RXBDSTAT	0x70	        /* RxBD count and status */
#define Z087_REG_SMBCTRL	0x74	        /* SMBus bitbang interface */
#define Z087_REG_COREREV	0x78	        /* core revision register */
#define Z087_REG_RXERRCNT1	0x7c	        /* Symbol/CRC errors count */
#define Z087_REG_RXERRCNT2	0x80	        /* # of rcvd Frames/busy Err count */
#define Z087_REG_TXERRCNT1	0x84	        /* FIFO underrun/Late coll. count */
#define Z087_REG_TXERRCNT2	0x88	        /* # of sent frames/TxBD full count */

/* TXDB Tx Buffer Descriptor Bits */
#define OETH_TX_BD_UNDERRUN	BIT(8)		/* Tx BD Underrun Status */
#define OETH_TX_BD_RETRY	GENMASK(7, 4)	/* Tx BD Retry Status */
#define OETH_TX_BD_RETLIM	BIT(3)		/* Tx BD Retransm Limit Stat */
#define OETH_TX_BD_LATECOL	BIT(2)		/* Tx BD Late Collision Stat */
#define OETH_TX_BD_DEFER	BIT(1)		/* Tx BD Defer Status */
#define OETH_TX_BD_CARRIER	BIT(0)		/* Tx BD Carrier Sense Lost Status */

/* RXDB Rx Buffer Descriptor Bits */
#define OETH_RX_BD_EMPTY	BIT(15)		/* Rx BD Empty */
#define OETH_RX_BD_OVERRUN	BIT(6)		/* Rx BD Overrun Status */
#define OETH_RX_BD_INVSYMB	BIT(5)		/* Rx BD Invalid Symbol Status */
#define OETH_RX_BD_DRIBBLE	BIT(4)		/* Rx BD Dribble Nibble Status */
#define OETH_RX_BD_TOOLONG	BIT(3)		/* Rx BD Too Long Status */
#define OETH_RX_BD_SHORT	BIT(2)		/* Rx BD Too Short Frame Status */
#define OETH_RX_BD_CRCERR	BIT(1)		/* Rx BD CRC Error Status */
#define OETH_RX_BD_LATECOL	BIT(0)		/* Rx BD Late Collision Status */

/* COREREV Core Revision Bits */
#define REG_COREREV_IRQNEWEN	BIT(8)		/* Enable new interrupt behavior */

/* MODER Register bits description */
#define OETH_MODER_RXEN		BIT(0)		/* Receive Enable */
#define OETH_MODER_TXEN		BIT(1)		/* Transmit Enable */
#define OETH_MODER_BRO		BIT(3)		/* Broadcast Enable*/
#define OETH_MODER_IAM		BIT(4)		/* Use Individual Hash */
#define OETH_MODER_PRO		BIT(5)		/* Promisc Mode */
#define OETH_MODER_IFG		BIT(6)		/* Min. IFG not required  REV01:NA */
#define OETH_MODER_EXDFREN	BIT(9)		/* Excess Defer REV01:NA	*/
#define OETH_MODER_FULLD	BIT(10)		/* Full Duplex */
#define OETH_MODER_CRCEN	BIT(13)		/* CRC Enable */
#define OETH_MODER_PAD		BIT(15)		/* Pad Enable */
#define OETH_MODER_RECSMALL	BIT(16)		/* Receive Small REV01:NA */
#define OETH_MODER_RX_IDLE	BIT(17)		/* RX Idle Status */
#define OETH_MODER_TX_IDLE	BIT(18)		/* TX Idle Status */
#define OETH_MODER_HD_AVAL	BIT(19)		/* Half duplex available */

/* INTS Interrupt Source Register bits description */
#define OETH_INT_TXF            BIT(0)          /* Transmit Frame IRQ */
#define OETH_INT_TXE		BIT(1)		/* Transmit Error IRQ */
#define OETH_INT_RXF		BIT(2)		/* Receive Frame IRQ */
#define OETH_INT_RXE		BIT(3)		/* Receive Error IRQ */

/* CMDR MII Command Register */
#define OETH_MIICMD_RSTAT	BIT(1)		/* Read Status */
#define OETH_MIICMD_WCTRLDATA	BIT(2)		/* Write Control Data */

/* MIISR MII Status Register */
#define OETH_MIISTATUS_BUSY	BIT(1)		/* MII Busy */

#endif /* _MEN_Z87_REGS_H_ */
