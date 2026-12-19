"""Device lifecycle daily rollup for BT and Zigbee devices.

Aggregates per-scan device discoveries into daily summaries,
reducing storage by ~6x while preserving first/last seen and signal stats.

The raw device rows live only a few hours: the periodic cleanup rolls them
up into hourly totals and deletes them. So a day is counted from its hourly
totals plus the raw rows not rolled up yet, skipping the raw rows of an hour
that is in both tables. Each pass recomputes today and the two days before,
and a stored day is never replaced by one that counts fewer sightings (the
hourly totals of an older day may have been purged since).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sigrift.bridge.storage.base import whole_hours_before
from sigrift.bridge.storage.bt_metadata import BT_RAW_NOT_ROLLED_UP
from sigrift.bridge.storage.zigbee_metadata import ZIGBEE_RAW_NOT_ROLLED_UP

logger = logging.getLogger(__name__)


class DeviceLifecycleStore:
    """Daily rollup of BT and Zigbee device discoveries."""

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def rollup_bt_daily(self) -> int:
        """Roll up the recent days of Bluetooth sightings into device_lifecycles_daily.

        first_seen and last_seen are hour starts for the hours rolled up
        already. Only the store's tenant is counted; the table's unique key
        has no tenant.
        """
        sql = f"""
            INSERT OR REPLACE INTO device_lifecycles_daily
                (date, node_id, device_type, device_id, device_name,
                 manufacturer, discovery_count, avg_signal_dbm,
                 min_signal_dbm, max_signal_dbm, first_seen, last_seen,
                 status, tenant_id)
            SELECT * FROM (
            SELECT
                date,
                node_id,
                'bt' AS device_type,
                device_id,
                COALESCE(MAX(device_name), '') AS device_name,
                COALESCE(MAX(manufacturer), '') AS manufacturer,
                SUM(n) AS discovery_count,
                SUM(signal_sum) / NULLIF(SUM(n), 0) AS avg_signal_dbm,
                MIN(lo) AS min_signal_dbm,
                MAX(hi) AS max_signal_dbm,
                MIN(first_seen) AS first_seen,
                MAX(last_seen) AS last_seen,
                'active' AS status,
                ? AS tenant_id
            FROM (
                SELECT substr(hour, 1, 10) AS date, node_id,
                       device_addr AS device_id, device_name, manufacturer,
                       observation_count AS n,
                       avg_rssi_dbm * observation_count AS signal_sum,
                       min_rssi_dbm AS lo, max_rssi_dbm AS hi,
                       hour AS first_seen, hour AS last_seen
                FROM bt_devices_hourly
                WHERE tenant_id = ? AND hour >= ?
                UNION ALL
                SELECT date(timestamp), node_id, device_addr, device_name,
                       manufacturer, 1, rssi_dbm, rssi_dbm, rssi_dbm,
                       timestamp, timestamp
                FROM bt_devices
                WHERE tenant_id = ? AND timestamp >= ?
                  AND {BT_RAW_NOT_ROLLED_UP.format(r="bt_devices")}
            )
            GROUP BY date, node_id, device_id
            ) AS fresh
            WHERE NOT EXISTS (
                SELECT 1 FROM device_lifecycles_daily AS stored
                WHERE stored.date = fresh.date
                  AND stored.node_id = fresh.node_id
                  AND stored.device_type = fresh.device_type
                  AND stored.device_id = fresh.device_id
                  AND stored.discovery_count > fresh.discovery_count
            )
        """
        tenant = self._ctx.tenant_id
        since = _recent_days()
        try:
            with self._ctx.write_transaction() as conn:
                cursor = conn.execute(sql, (tenant, tenant, since, tenant, since))
                count = cursor.rowcount
        except Exception as e:
            logger.warning("BT daily rollup failed: %s", e)
            return 0

        if count > 0:
            logger.info("BT daily rollup: %d lifecycle rows", count)
        return count

    def rollup_zigbee_daily(self) -> int:
        """Roll up the recent days of Zigbee sightings into device_lifecycles_daily.

        The signal columns hold LQI, and device_name the device type. The
        hourly totals keep only an average LQI, so for the hours rolled up
        already the minimum and maximum are those of the hourly averages.
        first_seen and last_seen are hour starts for those hours. Only the
        store's tenant is counted; the table's unique key has no tenant.
        """
        sql = f"""
            INSERT OR REPLACE INTO device_lifecycles_daily
                (date, node_id, device_type, device_id, device_name,
                 manufacturer, discovery_count, avg_signal_dbm,
                 min_signal_dbm, max_signal_dbm, first_seen, last_seen,
                 status, tenant_id)
            SELECT * FROM (
            SELECT
                date,
                node_id,
                'zigbee' AS device_type,
                device_id,
                COALESCE(MAX(device_name), '') AS device_name,
                COALESCE(MAX(manufacturer), '') AS manufacturer,
                SUM(n) AS discovery_count,
                SUM(signal_sum) / NULLIF(SUM(n), 0) AS avg_signal_dbm,
                MIN(lo) AS min_signal_dbm,
                MAX(hi) AS max_signal_dbm,
                MIN(first_seen) AS first_seen,
                MAX(last_seen) AS last_seen,
                'active' AS status,
                ? AS tenant_id
            FROM (
                SELECT substr(hour, 1, 10) AS date, node_id,
                       ieee_addr AS device_id, device_type AS device_name,
                       manufacturer, observation_count AS n,
                       avg_lqi * observation_count AS signal_sum,
                       avg_lqi AS lo, avg_lqi AS hi,
                       hour AS first_seen, hour AS last_seen
                FROM zigbee_devices_hourly
                WHERE tenant_id = ? AND hour >= ?
                UNION ALL
                SELECT date(timestamp), node_id, ieee_addr, device_type,
                       manufacturer, 1, lqi, lqi, lqi, timestamp, timestamp
                FROM zigbee_devices
                WHERE tenant_id = ? AND timestamp >= ?
                  AND {ZIGBEE_RAW_NOT_ROLLED_UP.format(r="zigbee_devices")}
            )
            GROUP BY date, node_id, device_id
            ) AS fresh
            WHERE NOT EXISTS (
                SELECT 1 FROM device_lifecycles_daily AS stored
                WHERE stored.date = fresh.date
                  AND stored.node_id = fresh.node_id
                  AND stored.device_type = fresh.device_type
                  AND stored.device_id = fresh.device_id
                  AND stored.discovery_count > fresh.discovery_count
            )
        """
        tenant = self._ctx.tenant_id
        since = _recent_days()
        try:
            with self._ctx.write_transaction() as conn:
                cursor = conn.execute(sql, (tenant, tenant, since, tenant, since))
                count = cursor.rowcount
        except Exception as e:
            logger.warning("Zigbee daily rollup failed: %s", e)
            return 0

        if count > 0:
            logger.info("Zigbee daily rollup: %d lifecycle rows", count)
        return count

    def archive_old_devices(
        self, bt_max_age_days: int = 7, zb_max_age_days: int = 7
    ) -> dict[str, int]:
        """Delete raw device rows older than threshold (already rolled up)."""
        results = {}
        cutoff_bt = (
            datetime.now(timezone.utc) - timedelta(days=bt_max_age_days)
        ).isoformat()
        cutoff_zb = (
            datetime.now(timezone.utc) - timedelta(days=zb_max_age_days)
        ).isoformat()

        with self._ctx.write_transaction() as conn:
            try:
                c = conn.execute(
                    "DELETE FROM bt_devices WHERE timestamp < ?", (cutoff_bt,)
                )
                results["archived_bt"] = c.rowcount
            except Exception as e:
                logger.debug("BT archive skipped: %s", e)
                results["archived_bt"] = 0
            try:
                c = conn.execute(
                    "DELETE FROM zigbee_devices WHERE timestamp < ?", (cutoff_zb,)
                )
                results["archived_zigbee"] = c.rowcount
            except Exception as e:
                logger.debug("Zigbee archive skipped: %s", e)
                results["archived_zigbee"] = 0

        total = sum(results.values())
        if total > 0:
            logger.info("Device archive: %s", results)
        return results

    def cleanup_lifecycles(self, max_age_days: int = 90) -> int:
        """Delete lifecycle summaries older than threshold."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).strftime(
            "%Y-%m-%d"
        )
        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM device_lifecycles_daily WHERE date < ?",
                (cutoff,),
            )
            count = cursor.rowcount

        if count > 0:
            logger.info("Cleaned up %d old device lifecycle rows", count)
        return count

    def get_lifecycles(
        self,
        days: int = 7,
        device_type: str | None = None,
        node_id: str | None = None,
    ) -> list[dict]:
        """Query device lifecycles."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
            "%Y-%m-%d"
        )
        sql = "SELECT * FROM device_lifecycles_daily WHERE date >= ?"
        params: list[Any] = [cutoff]
        if device_type:
            sql += " AND device_type = ?"
            params.append(device_type)
        if node_id:
            sql += " AND node_id = ?"
            params.append(node_id)
        sql += " ORDER BY date DESC, last_seen DESC LIMIT 10000"

        conn = self._ctx.get_conn()
        conn.row_factory = _dict_factory
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.row_factory = None

    def run_daily_rollup(self) -> dict[str, int]:
        """Run all daily rollup operations."""
        return {
            "bt_lifecycles": self.rollup_bt_daily(),
            "zigbee_lifecycles": self.rollup_zigbee_daily(),
        }


def _recent_days() -> str:
    """The first date the daily roll-ups recompute: today and the two days before."""
    return whole_hours_before(48)[:10]


def _dict_factory(cursor, row):
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}
