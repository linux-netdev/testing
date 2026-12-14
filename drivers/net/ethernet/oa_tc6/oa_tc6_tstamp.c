// SPDX-License-Identifier: GPL-2.0+
/*
 * OPEN Alliance 10BASE-T1x MAC-PHY Serial Interface framework
 *
 * Author: Selvamani Rajagopal <selvamani.rajagopal@onsemi.com>
 */

#include <linux/interrupt.h>

#include "oa_tc6_std_def.h"

/* Duration in milliseconds the ioctl waits for the IRQ thread to claim
 * a config request before it times out.
 */
#define OA_TC6_TS_CFG_WAIT_MS	100

static int oa_tc6_set_hwtstamp_settings(struct oa_tc6 *tc6,
					const struct hwtstamp_config *ts_cfg)
{
	u32 regs[OA_TC6_CFG0_TO_IMASK0_REG_COUNT];
	u32 cfg0, irqm, status0;
	int ret, restore_ret;

	/* CONFIG0, STATUS0 and INT_MASK0 span one register block, so a
	 * single control transaction covers all three.
	 */
	ret = oa_tc6_read_registers(tc6, OA_TC6_REG_CONFIG0, regs,
				    ARRAY_SIZE(regs));
	if (ret) {
		dev_err(&tc6->spi->dev, "Failed to read CFG0 block\n");
		return ret;
	}

	cfg0 = regs[OA_TC6_CFG0_VAL_OFFSET];
	status0 = regs[OA_TC6_STATUS0_VAL_OFFSET];
	irqm = regs[OA_TC6_IRQM_VAL_OFFSET];

	/* Hardware timestamp feature supports 64-bit timestamp only */
	if (ts_cfg->tx_type == HWTSTAMP_TX_ON ||
	    ts_cfg->rx_filter == HWTSTAMP_FILTER_ALL)
		cfg0 |= (OA_TC6_CONFIG0_FTSE_ENABLE |
			 OA_TC6_CONFIG0_FTSS_64BIT_TSTAMP);
	else
		cfg0 &= ~OA_TC6_CONFIG0_FTSE_ENABLE;

	if (ts_cfg->tx_type == HWTSTAMP_TX_ON)
		irqm &= ~OA_TC6_INT_MASK0_TTSCA_MASK;
	else
		irqm |= OA_TC6_INT_MASK0_TTSCA_MASK;

	/* STATUS0 is write-one-to-clear, so this acknowledges a capture
	 * without delivering its timestamp. Skip it while TX timestamping
	 * stays enabled, where a capture may still be outstanding.
	 */
	status0 &= OA_TC6_STATUS0_TTSCA_MASK;
	if (status0 && (tc6->ts_cfg.tx_type != HWTSTAMP_TX_ON ||
			ts_cfg->tx_type != HWTSTAMP_TX_ON)) {
		ret = oa_tc6_write_register(tc6, OA_TC6_REG_STATUS0,
					    status0);
		if (ret) {
			dev_err(&tc6->spi->dev,
				"failed to write STATUS0 register\n");
			return ret;
		}
	}

	ret = oa_tc6_write_register(tc6, OA_TC6_REG_INT_MASK0, irqm);
	if (!ret) {
		ret = oa_tc6_write_register(tc6, OA_TC6_REG_CONFIG0, cfg0);
		if (!ret) {
			spin_lock_bh(&tc6->tx_skb_lock);
			tc6->ts_cfg = *ts_cfg;
			spin_unlock_bh(&tc6->tx_skb_lock);

			return 0;
		}

		dev_err(&tc6->spi->dev, "Failed to write CONFIG0\n");

		cfg0 = regs[OA_TC6_CFG0_VAL_OFFSET];
		restore_ret = oa_tc6_write_register(tc6, OA_TC6_REG_CONFIG0,
						    cfg0);
		if (restore_ret) {
			dev_err(&tc6->spi->dev,
				"Failed to restore CONFIG0: %d\n",
				restore_ret);
			return ret;
		}
	} else {
		dev_err(&tc6->spi->dev, "Failed to write INT_MASK0\n");
	}

	irqm = regs[OA_TC6_IRQM_VAL_OFFSET];
	restore_ret = oa_tc6_write_register(tc6, OA_TC6_REG_INT_MASK0,
					    irqm);
	if (restore_ret)
		dev_err(&tc6->spi->dev, "Failed to restore INT_MASK0: %d\n",
			restore_ret);

	return ret;
}

/* Called by the threaded IRQ handler. New TX timestamp requests are
 * suppressed while TX timestamping is being turned off. Wait for TTSC
 * events for pending and abandoned requests to be acknowledged before
 * applying the config. The ioctl cancels an unclaimed request if the
 * wait expires.
 */
void oa_tc6_hwtstamp_req_process(struct oa_tc6 *tc6)
{
	struct hwtstamp_config cfg;
	bool ready = false;

	if (!READ_ONCE(tc6->ts_cfg_req))
		return;

	spin_lock_bh(&tc6->tx_skb_lock);
	if (tc6->ts_cfg_req) {
		if (tc6->ts_cfg_new.tx_type == HWTSTAMP_TX_ON ||
		    !(tc6->ttsc_pending | tc6->ttsc_held)) {
			cfg = tc6->ts_cfg_new;
			tc6->ts_cfg_req = false;
			ready = true;
		}
	}
	spin_unlock_bh(&tc6->tx_skb_lock);

	if (ready) {
		tc6->ts_cfg_ret = oa_tc6_set_hwtstamp_settings(tc6, &cfg);
		complete(&tc6->ts_cfg_done);
	}
}

/* Called with tx_skb_lock held, right after disable_traffic is set, when the
 * threaded IRQ handler stops handling requests.
 */
void oa_tc6_hwtstamp_req_abort(struct oa_tc6 *tc6)
{
	lockdep_assert_held(&tc6->tx_skb_lock);

	if (!tc6->ts_cfg_req)
		return;

	tc6->ts_cfg_req = false;
	tc6->ts_cfg_ret = -EIO;
	complete(&tc6->ts_cfg_done);
}

/* Post the config to the threaded IRQ handler and wait for the result.
 * The caller holds RTNL, so there is one request at a time.
 */
static int oa_tc6_hwtstamp_post(struct oa_tc6 *tc6,
				const struct hwtstamp_config *ts_cfg)
{
	unsigned long wait = msecs_to_jiffies(OA_TC6_TS_CFG_WAIT_MS);

	spin_lock_bh(&tc6->tx_skb_lock);
	if (tc6->disable_traffic) {
		spin_unlock_bh(&tc6->tx_skb_lock);
		return -EIO;
	}

	tc6->ts_cfg_new = *ts_cfg;
	tc6->ts_cfg_req = true;
	spin_unlock_bh(&tc6->tx_skb_lock);
	irq_wake_thread(tc6->spi->irq, tc6);

	if (!wait_for_completion_timeout(&tc6->ts_cfg_done, wait)) {
		spin_lock_bh(&tc6->tx_skb_lock);
		if (tc6->ts_cfg_req) {
			tc6->ts_cfg_req = false;
			spin_unlock_bh(&tc6->tx_skb_lock);
			return -ETIMEDOUT;
		}
		spin_unlock_bh(&tc6->tx_skb_lock);

		/* Already claimed or request aborted. */
		wait_for_completion(&tc6->ts_cfg_done);
	}

	return tc6->ts_cfg_ret;
}

/**
 * oa_tc6_hwtstamp_get - gets hardware timestamp config
 * @tc6: oa_tc6 struct.
 * @cfg: kernel copy of hardware timestamp config
 *
 * Returns the last successfully applied configuration, or the initial
 * default.
 */
void oa_tc6_hwtstamp_get(struct oa_tc6 *tc6,
			 struct kernel_hwtstamp_config *cfg)
{
	hwtstamp_config_to_kernel(cfg, &tc6->ts_cfg);
}
EXPORT_SYMBOL_GPL(oa_tc6_hwtstamp_get);

/**
 * oa_tc6_hwtstamp_set - sets hardware timestamp config
 * @tc6: oa_tc6 struct.
 * @cfg: kernel copy of hardware timestamp config. Its rx_filter is updated
 *	with the filter that was programmed.
 *
 * All received frames are timestamped, so any @cfg->rx_filter other than
 * HWTSTAMP_FILTER_NONE, or @cfg->tx_type HWTSTAMP_TX_ON, results in
 * HWTSTAMP_FILTER_ALL. Setting TX timestamping to off may wait for
 * outstanding TX timestamps.
 *
 * Return: 0 on success, -EOPNOTSUPP if no PTP clock is registered, -EIO if
 * the interface is down or traffic handling has stopped, -ERANGE if
 * @cfg->tx_type or @cfg->rx_filter is not supported, -ETIMEDOUT if the
 * request is not picked up within 100 ms, otherwise a negative error code
 * from the register access.
 */
int oa_tc6_hwtstamp_set(struct oa_tc6 *tc6,
			struct kernel_hwtstamp_config *cfg)
{
	struct hwtstamp_config ts_cfg;
	int ret;

	/* Set only when STDCAP advertised the capability and the PHC
	 * registered, which is what ethtool -T reports.
	 */
	if (!tc6->ptp_clock)
		return -EOPNOTSUPP;

	if (!netif_running(tc6->netdev))
		return -EIO;

	switch (cfg->tx_type) {
	case HWTSTAMP_TX_OFF:
	case HWTSTAMP_TX_ON:
		break;
	default:
		return -ERANGE;
	}

	switch (cfg->rx_filter) {
	case HWTSTAMP_FILTER_NONE:
	case HWTSTAMP_FILTER_ALL:
	case HWTSTAMP_FILTER_SOME:
	case HWTSTAMP_FILTER_PTP_V1_L4_EVENT:
	case HWTSTAMP_FILTER_PTP_V1_L4_SYNC:
	case HWTSTAMP_FILTER_PTP_V1_L4_DELAY_REQ:
	case HWTSTAMP_FILTER_PTP_V2_L4_EVENT:
	case HWTSTAMP_FILTER_PTP_V2_L4_SYNC:
	case HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ:
	case HWTSTAMP_FILTER_PTP_V2_L2_EVENT:
	case HWTSTAMP_FILTER_PTP_V2_L2_SYNC:
	case HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ:
	case HWTSTAMP_FILTER_PTP_V2_EVENT:
	case HWTSTAMP_FILTER_PTP_V2_SYNC:
	case HWTSTAMP_FILTER_PTP_V2_DELAY_REQ:
	case HWTSTAMP_FILTER_NTP_ALL:
		break;
	default:
		return -ERANGE;
	}

	hwtstamp_config_from_kernel(&ts_cfg, cfg);

	/* Supports timestamping all traffic */
	if (cfg->rx_filter != HWTSTAMP_FILTER_NONE ||
	    cfg->tx_type == HWTSTAMP_TX_ON)
		ts_cfg.rx_filter = HWTSTAMP_FILTER_ALL;

	ret = oa_tc6_hwtstamp_post(tc6, &ts_cfg);
	if (ret)
		return ret;

	/* Report what was programmed, not what was requested */
	cfg->rx_filter = ts_cfg.rx_filter;

	return 0;
}
EXPORT_SYMBOL_GPL(oa_tc6_hwtstamp_set);

/**
 * oa_tc6_get_ts_stats - Provides timestamping stats
 * @tc6: oa_tc6 struct.
 * @stats: ethtool data structure to fill in
 */
void oa_tc6_get_ts_stats(struct oa_tc6 *tc6,
			 struct ethtool_ts_stats *stats)
{
	spin_lock_bh(&tc6->tx_skb_lock);
	stats->pkts = tc6->tx_hwtstamp_pkts;
	stats->err = tc6->tx_hwtstamp_err;
	stats->lost = tc6->tx_hwtstamp_lost;
	spin_unlock_bh(&tc6->tx_skb_lock);
}
EXPORT_SYMBOL_GPL(oa_tc6_get_ts_stats);

/**
 * oa_tc6_get_ts_info - Provides timestamp info for ethtool
 * @tc6: oa_tc6 struct.
 * @info: ethtool timestamping info structure
 *
 * Reports the timestamping capabilities and PHC index to ethtool when the
 * PTP clock is registered. Otherwise, leaves @info unchanged.
 *
 * Return: 0 (success).
 */
int oa_tc6_get_ts_info(struct oa_tc6 *tc6,
		       struct kernel_ethtool_ts_info *info)
{
	if (!tc6->ptp_clock)
		return 0;

	info->so_timestamping = SOF_TIMESTAMPING_RAW_HARDWARE |
				SOF_TIMESTAMPING_TX_HARDWARE |
				SOF_TIMESTAMPING_RX_HARDWARE;
	info->phc_index = ptp_clock_index(tc6->ptp_clock);
	info->tx_types = BIT(HWTSTAMP_TX_OFF) | BIT(HWTSTAMP_TX_ON);
	info->rx_filters = BIT(HWTSTAMP_FILTER_NONE) |
			   BIT(HWTSTAMP_FILTER_ALL);
	return 0;
}
EXPORT_SYMBOL_GPL(oa_tc6_get_ts_info);
