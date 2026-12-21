"""Bluetooth device metadata storage and queries sub-store.

Handles Bluetooth device insertion, device aggregation, timeline queries,
hourly roll-up, and cleanup.  Follows the same architecture as
``WiFiMetadataStore`` with raw + hourly merging.

All queries merge data from both ``bt_devices`` (raw recent rows)
and ``bt_devices_hourly`` (rolled-up historical summaries) using
weighted averages for RSSI.  Raw data takes precedence for attribute
columns.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sigrift.bridge.cache import MISSING, CacheTag, TTLCache
from sigrift.bridge.storage.base import recent_window

logger = logging.getLogger(__name__)

#: SQL condition on a raw ``bt_devices`` row, ``{r}`` being the table or its
#: alias: false when the hourly total of its key (hour, device, node,
#: tenant) is stored. A read that adds raw rows and hourly totals skips such
#: rows, so an hour that is in both tables (between its roll-up and its
#: purge, or after a failed purge) counts once. Rows newer than the newest
#: stored hour need no lookup.
BT_RAW_NOT_ROLLED_UP = """CASE WHEN {r}.timestamp >= (
                SELECT COALESCE(strftime('%Y-%m-%dT%H:00:00', MAX(hour), '+1 hour'), '')
                FROM bt_devices_hourly)
            THEN 1 ELSE NOT EXISTS (
                SELECT 1 FROM bt_devices_hourly AS rolled
                WHERE rolled.hour = strftime('%Y-%m-%dT%H:00:00', {r}.timestamp)
                  AND rolled.device_addr = {r}.device_addr
                  AND rolled.node_id = {r}.node_id
                  AND rolled.tenant_id = {r}.tenant_id)
            END"""

#: Seconds a windowed device list is kept. A busy database takes a while to
#: read a whole day of raw rows, and the Bluetooth tab asks every 15 s. New
#: sightings of listed devices wait for it; a new device clears it.
_WINDOW_TTL = 15.0
_WINDOW_KEY = "bt_window_devices"


def _as_utc(stamp: str | None) -> str | None:
    """Give a stored time without an offset (an hourly total's hour) +00:00.

    Every stored time is UTC; without the offset a browser reads it as local
    time.
    """
    if not stamp or len(stamp) < 19:
        return stamp
    rest = stamp[19:]
    if "+" in rest or "-" in rest or rest.endswith("Z"):
        return stamp
    return stamp + "+00:00"


def _flatten_uuids(value: Any, into: set[str]) -> None:
    """Add the service UUID strings of a decoded JSON value to *into*.

    A raw row stores a list of UUIDs, an hourly total a list of such lists. A
    bare string is one UUID (never its characters); null and other values
    are skipped.
    """
    if isinstance(value, str):
        if value:
            into.add(value)
    elif isinstance(value, list):
        for item in value:
            _flatten_uuids(item, into)


def _service_uuids(concat: str | None) -> set[str]:
    """Decode a ``GROUP_CONCAT`` of stored JSON service lists.

    The values are joined with commas, so together they read as one JSON
    array. If one of them is not valid JSON, the valid ones still count.
    """
    found: set[str] = set()
    if not concat:
        return found
    try:
        _flatten_uuids(json.loads("[" + concat + "]"), found)
        return found
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    at = 0
    while at < len(concat):
        try:
            value, at = decoder.raw_decode(concat, at)
        except ValueError:
            # Skip to the next value: the next comma that starts a list.
            nxt = concat.find(",[", at + 1)
            if nxt < 0:
                break
            at = nxt + 1
            continue
        _flatten_uuids(value, found)
        if concat.startswith(",", at):
            at += 1
    return found


class BtMetadataStore:
    """Bluetooth device metadata storage backed by a :class:`SharedContext`.

    Parameters
    ----------
    ctx : SharedContext
        Shared infrastructure (connection, write lock, cache).
    """

    def __init__(self, ctx) -> None:
        from sigrift.bridge.storage.base import SharedContext

        self._ctx: SharedContext = ctx
        # The addresses of the last windowed read (see _window_devices).
        self._window_addrs: frozenset[str] = frozenset()

    # ------------------------------------------------------------------
    # MAC anonymization
    # ------------------------------------------------------------------

    @staticmethod
    def _anonymize_mac(mac: str, secret: bytes) -> str:
        """Pseudonymize a MAC/device address using HMAC-SHA256.

        Preserves the OUI (first 3 octets) for vendor identification
        and replaces the device portion with HMAC-derived hex.
        """
        if not mac:
            return mac
        clean = mac.replace(":", "").replace("-", "").replace(".", "").lower()
        if len(clean) < 6:
            return mac
        oui = clean[:6]
        device = clean[6:]
        h = hmac.new(secret, clean.encode(), hashlib.sha256).hexdigest()
        anon_device = h[: len(device)] if device else ""
        result = oui + anon_device
        return ":".join(result[i : i + 2] for i in range(0, len(result), 2))

    # ------------------------------------------------------------------
    # Insert
    # ------------------------------------------------------------------

    def insert_bt_devices(
        self,
        records: list[dict],
        mac_secret: str | None = None,
    ) -> int:
        """Bulk insert Bluetooth device records.

        Parameters
        ----------
        records : list[dict]
            Bluetooth device records to insert.
        mac_secret : str or None
            If provided, anonymize device_addr fields.

        Returns
        -------
        int
            Number of rows inserted.
        """
        if not records:
            return 0

        secret_bytes = mac_secret.encode() if mac_secret else None

        rows = []
        for r in records:
            device_addr = r.get("device_addr", "")
            if secret_bytes and device_addr:
                device_addr = self._anonymize_mac(device_addr, secret_bytes)
            rows.append(
                (
                    device_addr,
                    r.get("device_name", ""),
                    r.get("device_type", "unknown"),
                    r.get("device_class", 0),
                    r.get("device_class_name", ""),
                    r.get("appearance", 0),
                    r.get("rssi_dbm", 0.0),
                    r.get("tx_power_dbm"),
                    r.get("manufacturer_id"),
                    r.get("manufacturer", ""),
                    r.get("vendor", ""),
                    json.dumps(r.get("service_uuids", [])),
                    json.dumps(r.get("adv_data", {})),
                    r.get("connectable", 1),
                    r.get("bonded", 0),
                    r.get("channel", 0),
                    r.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    r.get("node_id", ""),
                    self._ctx.tenant_id,
                )
            )

        sql = """
            INSERT INTO bt_devices (
                device_addr, device_name, device_type, device_class,
                device_class_name, appearance, rssi_dbm, tx_power_dbm,
                manufacturer_id, manufacturer, vendor, service_uuids,
                adv_data, connectable, bonded, channel, timestamp,
                node_id, tenant_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        with self._ctx.write_transaction() as conn:
            cursor = conn.executemany(sql, rows)
        self._ctx.cache.invalidate_prefix(
            CacheTag.GET_BT_DEVICES,
            CacheTag.GET_BT_STATS,
            CacheTag.GET_BT_TIMELINE,
        )
        if any(row[0] and row[0] not in self._window_addrs for row in rows):
            # A device the windowed reads do not list yet: list it now.
            self._ctx.cache.invalidate_prefix(_WINDOW_KEY)
        inserted = cursor.rowcount
        logger.debug("Inserted %d bt device records", inserted)
        return inserted

    # ------------------------------------------------------------------
    # Device queries
    # ------------------------------------------------------------------

    def get_bt_devices(
        self,
        limit: int = 100,
        device_type: str | None = None,
        node_id: str | None = None,
        *,
        hours: int | None = None,
        with_services: bool = False,
    ) -> list[dict[str, Any]]:
        """Aggregate Bluetooth devices by device_addr (raw + hourly).

        Parameters
        ----------
        limit : int
            Most devices returned.
        device_type : str or None
            Only devices of this type. In a window, the type is the one each
            device is listed with.
        node_id : str or None
            Only what this node heard.
        hours : int or None
            Only devices heard in the last *hours* hours (see
            ``storage.base.recent_window``), newest first. Without it, every
            stored device, the most often heard first.
        with_services : bool
            Add each device's service UUIDs (``service_uuids``, sorted).

        Returns
        -------
        list[dict]
            Each entry: device_addr, device_name, device_type, avg RSSI,
            observation count, last seen (with its UTC offset), node IDs.
        """
        cache_key = TTLCache.make_key(
            "get_bt_devices",
            limit=limit,
            device_type=device_type,
            node_id=node_id,
            hours=hours,
            with_services=with_services or None,
        )
        cached = self._ctx.cache.get(cache_key)
        if cached is not MISSING:
            return cached

        if hours is not None:
            # Every device of the window with the type it is listed with, so
            # the type buttons split exactly the devices of "All".
            entries = [
                entry
                for entry in self._window_devices(hours, node_id).values()
                if device_type is None or entry["device_type"] == device_type
            ]
            entries.sort(
                key=lambda e: (e["last_seen"] or "", e["device_addr"]), reverse=True
            )
            ttl = _WINDOW_TTL
        else:
            raw_sql, hourly_sql, raw_params, hourly_params = self._device_queries(
                device_type=device_type, node_id=node_id, services=with_services
            )
            with self._ctx.read_snapshot() as conn:
                raw_rows = conn.execute(raw_sql, raw_params).fetchall()
                hourly_rows = conn.execute(hourly_sql, hourly_params).fetchall()
            entries = sorted(
                self._merge_devices(raw_rows, hourly_rows).values(),
                key=lambda x: x["observation_count"],
                reverse=True,
            )
            ttl = 4.0

        results = []
        for entry in entries[:limit]:
            out = dict(entry)
            out["node_ids"] = sorted(out["node_ids"])
            services = out.pop("service_uuids", set())
            if with_services:
                out["service_uuids"] = sorted(services)
            results.append(out)
        self._ctx.cache.put(cache_key, results, ttl=ttl)
        return results

    def _device_queries(
        self,
        *,
        since: tuple[str, str] | None = None,
        device_type: str | None = None,
        node_id: str | None = None,
        services: bool = False,
    ) -> tuple[str, str, list[Any], list[Any]]:
        """Build the per-device raw and hourly SELECTs and their parameters.

        With *since* (``recent_window``'s pair) the rows are read through the
        time indexes: the other terms are written with a unary plus, which
        keeps SQLite off the tenant, type and device indexes. Without it the
        statements are the unwindowed ones, with no such hints.
        """
        tf_clause, tf_params = self._ctx.tenant_filter()
        hint = "+" if since is not None else ""
        clauses = [f"{hint}{tf_clause}", f"{hint}device_addr != ''"]
        params: list[Any] = list(tf_params)
        if device_type is not None:
            clauses.append(f"{hint}device_type = ?")
            params.append(device_type)
        if node_id is not None:
            clauses.append(f"{hint}node_id = ?")
            params.append(node_id)
        where = " AND ".join(clauses)
        raw_where = hourly_where = where
        raw_params = hourly_params = params
        if since is not None:
            raw_where = f"{where} AND timestamp >= ?"
            hourly_where = f"{where} AND hour >= ?"
            raw_params = [*params, since[0]]
            hourly_params = [*params, since[1]]
        raw_services = hourly_services = ""
        if services:
            raw_services = (
                ",\n                GROUP_CONCAT(DISTINCT CASE WHEN service_uuids"
                " != '[]' THEN service_uuids END) as service_uuids"
            )
            hourly_services = (
                ",\n                GROUP_CONCAT(DISTINCT CASE WHEN service_uuids_json"
                " != '[]' THEN service_uuids_json END) as service_uuids"
            )

        # -- Raw query (recent data) --
        raw_sql = f"""
            SELECT
                device_addr,
                MAX(device_name) as device_name,
                MAX(device_type) as device_type,
                MAX(device_class) as device_class,
                MAX(device_class_name) as device_class_name,
                MAX(manufacturer) as manufacturer,
                MAX(vendor) as vendor,
                AVG(rssi_dbm) as avg_rssi_dbm,
                COUNT(*) as observation_count,
                MAX(timestamp) as last_seen,
                GROUP_CONCAT(DISTINCT node_id) as node_ids{raw_services}
            FROM bt_devices
            WHERE {raw_where} AND {BT_RAW_NOT_ROLLED_UP.format(r="bt_devices")}
            GROUP BY {hint}device_addr
        """

        # -- Hourly aggregate query (historical) --
        hourly_sql = f"""
            SELECT
                device_addr,
                MAX(device_name) as device_name,
                MAX(device_type) as device_type,
                MAX(device_class) as device_class,
                MAX(manufacturer) as manufacturer,
                MAX(vendor) as vendor,
                SUM(observation_count * avg_rssi_dbm) / SUM(observation_count) as avg_rssi_dbm,
                SUM(observation_count) as observation_count,
                MAX(hour) as last_seen,
                GROUP_CONCAT(DISTINCT node_id) as node_ids{hourly_services}
            FROM bt_devices_hourly
            WHERE {hourly_where}
            GROUP BY {hint}device_addr
        """
        return raw_sql, hourly_sql, raw_params, hourly_params

    @staticmethod
    def _merge_devices(raw_rows, hourly_rows) -> dict[str, dict[str, Any]]:
        """Merge the per-device raw and hourly rows by device_addr.

        Raw rows give the attributes; the counts add up and the levels are
        averaged by count. ``node_ids`` and ``service_uuids`` are sets.
        """
        merged: dict[str, dict[str, Any]] = {}
        for r in raw_rows:
            d = dict(r)
            d["_raw_obs"] = d["observation_count"]
            d["_raw_rssi_sum"] = (d.get("avg_rssi_dbm") or 0.0) * d["observation_count"]
            d["node_ids"] = {n for n in (d.get("node_ids") or "").split(",") if n}
            d["service_uuids"] = _service_uuids(d.get("service_uuids"))
            d["last_seen"] = _as_utc(d.get("last_seen"))
            merged[d["device_addr"]] = d

        for r in hourly_rows:
            h = dict(r)
            addr = h["device_addr"]
            h_obs = h["observation_count"] or 0
            h_rssi_sum = (h.get("avg_rssi_dbm") or 0.0) * h_obs
            h_nodes = {n for n in (h.get("node_ids") or "").split(",") if n}
            h_services = _service_uuids(h.get("service_uuids"))
            h_seen = _as_utc(h.get("last_seen"))

            if addr in merged:
                m = merged[addr]
                total_obs = m["_raw_obs"] + h_obs
                m["observation_count"] = total_obs
                if total_obs > 0:
                    m["avg_rssi_dbm"] = (m["_raw_rssi_sum"] + h_rssi_sum) / total_obs
                m["node_ids"] |= h_nodes
                m["service_uuids"] |= h_services
                if h_seen and (not m["last_seen"] or h_seen > m["last_seen"]):
                    m["last_seen"] = h_seen
            else:
                h["_raw_obs"] = 0
                h["avg_rssi_dbm"] = h.get("avg_rssi_dbm") or 0.0
                h["node_ids"] = h_nodes
                h["service_uuids"] = h_services
                h["last_seen"] = h_seen
                merged[addr] = h

        for entry in merged.values():
            entry.pop("_raw_obs", None)
            entry.pop("_raw_rssi_sum", None)
            entry["avg_rssi_dbm"] = round(entry.get("avg_rssi_dbm") or 0.0, 1)
        return merged

    def _window_devices(
        self, hours: int, node_id: str | None = None
    ) -> dict[str, dict[str, Any]]:
        """Every device heard in the last *hours* hours, merged, by address.

        The device list and the stats both count from this, so they agree.
        Each entry has the merged attributes, ``node_ids`` and
        ``service_uuids`` (sets). Do not change the result: it is cached.
        """
        cache_key = TTLCache.make_key(_WINDOW_KEY, hours=hours, node_id=node_id)
        cached = self._ctx.cache.get(cache_key)
        if cached is not MISSING:
            return cached
        raw_sql, hourly_sql, raw_params, hourly_params = self._device_queries(
            since=recent_window(hours), node_id=node_id, services=True
        )
        with self._ctx.read_snapshot() as conn:
            raw_rows = conn.execute(raw_sql, raw_params).fetchall()
            hourly_rows = conn.execute(hourly_sql, hourly_params).fetchall()
        merged = self._merge_devices(raw_rows, hourly_rows)
        self._window_addrs = frozenset(merged)
        self._ctx.cache.put(cache_key, merged, ttl=_WINDOW_TTL)
        return merged

    def get_bt_device_detail(self, device_addr: str) -> dict[str, Any] | None:
        """Return aggregated detail for a single Bluetooth device (raw + hourly).

        Parameters
        ----------
        device_addr : str
            Device address to look up.

        Returns
        -------
        dict or None
            Device info dict, or None if not found in either source.
        """
        tf_clause, tf_params = self._ctx.tenant_filter()
        skip = BT_RAW_NOT_ROLLED_UP.format(r="bt_devices")

        with self._ctx.read_snapshot() as conn:
            raw_row = conn.execute(
                f"""
                SELECT
                    device_addr,
                    MAX(device_name) as device_name,
                    MAX(device_type) as device_type,
                    MAX(device_class) as device_class,
                    MAX(device_class_name) as device_class_name,
                    MAX(manufacturer) as manufacturer,
                    MAX(vendor) as vendor,
                    AVG(rssi_dbm) as avg_rssi_dbm,
                    COUNT(*) as observation_count,
                    MAX(timestamp) as last_seen,
                    GROUP_CONCAT(DISTINCT node_id) as node_ids
                FROM bt_devices
                WHERE {tf_clause} AND device_addr = ? AND {skip}
                GROUP BY device_addr
                """,
                tf_params + [device_addr],
            ).fetchone()

            hourly_row = conn.execute(
                f"""
                SELECT
                    device_addr,
                    MAX(device_name) as device_name,
                    MAX(device_type) as device_type,
                    MAX(device_class) as device_class,
                    MAX(manufacturer) as manufacturer,
                    MAX(vendor) as vendor,
                    SUM(observation_count * avg_rssi_dbm) / SUM(observation_count) as avg_rssi_dbm,
                    SUM(observation_count) as observation_count,
                    MAX(hour) as last_seen,
                    GROUP_CONCAT(DISTINCT node_id) as node_ids
                FROM bt_devices_hourly
                WHERE {tf_clause} AND device_addr = ?
                GROUP BY device_addr
                """,
                tf_params + [device_addr],
            ).fetchone()

        if raw_row is None and hourly_row is None:
            return None

        if raw_row is not None and hourly_row is not None:
            raw = dict(raw_row)
            hourly = dict(hourly_row)
            raw_obs = raw["observation_count"]
            h_obs = hourly["observation_count"] or 0
            total = raw_obs + h_obs
            raw_rssi = (raw.get("avg_rssi_dbm") or 0.0) * raw_obs
            h_rssi = (hourly.get("avg_rssi_dbm") or 0.0) * h_obs

            device = raw  # Prefer raw for attribute columns
            device["observation_count"] = total
            if total > 0:
                device["avg_rssi_dbm"] = (raw_rssi + h_rssi) / total
            raw_nodes = {n for n in (raw.get("node_ids") or "").split(",") if n}
            h_nodes = {n for n in (hourly.get("node_ids") or "").split(",") if n}
            device["node_ids"] = sorted(raw_nodes | h_nodes)
        elif raw_row is not None:
            device = dict(raw_row)
            node_str = device.get("node_ids", "")
            device["node_ids"] = [n for n in (node_str or "").split(",") if n]
        else:
            device = dict(hourly_row)
            node_str = device.get("node_ids", "")
            device["node_ids"] = [n for n in (node_str or "").split(",") if n]

        device["avg_rssi_dbm"] = round(device.get("avg_rssi_dbm") or 0.0, 1)
        return device

    # ------------------------------------------------------------------
    # Summary stats
    # ------------------------------------------------------------------

    def get_bt_stats(self) -> dict[str, Any]:
        """Summary Bluetooth statistics over the last 24 hours (raw + hourly).

        The devices are those of the 24 h device list
        (``get_bt_devices(hours=24)``), each counted once under the type
        and manufacturer it is listed with, so the type counts add up to
        the total. The active node IDs are those of the last hour.

        Returns
        -------
        dict
            total_devices, type_breakdown, top_manufacturers, active_bt_nodes,
            ble_count, classic_count.
        """
        cache_key = TTLCache.make_key("get_bt_stats")
        cached = self._ctx.cache.get(cache_key)
        if cached is not MISSING:
            return cached

        tf_clause, tf_params = self._ctx.tenant_filter()
        devices = self._window_devices(24).values()
        total_devices = len(devices)
        type_breakdown = dict(Counter(d["device_type"] for d in devices))
        makers = Counter(d["manufacturer"] for d in devices if d["manufacturer"])
        top_manufacturers = [
            {"manufacturer": name, "device_count": count}
            for name, count in sorted(makers.items(), key=lambda m: (-m[1], m[0]))[:10]
        ]

        # Active BT node IDs (last 1 hour), through the time index
        node_cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        conn = self._ctx.get_conn()
        bt_nodes = conn.execute(
            f"SELECT DISTINCT node_id FROM bt_devices "
            f"WHERE +{tf_clause} AND +node_id != '' AND timestamp >= ?",
            tf_params + [node_cutoff],
        ).fetchall()
        active_bt_nodes = [r["node_id"] for r in bt_nodes]

        result = {
            "total_devices": total_devices,
            "type_breakdown": type_breakdown,
            "top_manufacturers": top_manufacturers,
            "active_bt_nodes": active_bt_nodes,
            # The Bluetooth tab's BLE and Classic cards. Dual and unknown
            # devices count in the total only.
            "ble_count": type_breakdown.get("ble", 0),
            "classic_count": type_breakdown.get("classic", 0),
        }
        self._ctx.cache.put(cache_key, result, ttl=18.0)
        return result

    # ------------------------------------------------------------------
    # Timeline
    # ------------------------------------------------------------------

    def get_bt_timeline(
        self,
        device_addr: str,
        hours: int = 24,
    ) -> list[dict[str, Any]]:
        """RSSI over time for a Bluetooth device (raw + hourly).

        Parameters
        ----------
        device_addr : str
            Device address filter.
        hours : int
            Lookback window.
        """
        cache_key = TTLCache.make_key(
            "get_bt_timeline",
            device_addr=device_addr,
            hours=hours,
        )
        cached = self._ctx.cache.get(cache_key)
        if cached is not MISSING:
            return cached

        # Hourly totals from the start of the hour the window starts in:
        # the raw rows of a stored hour are skipped (BT_RAW_NOT_ROLLED_UP).
        cutoff, cutoff_hour = recent_window(hours)

        tf_clause, tf_params = self._ctx.tenant_filter()

        # -- Raw query --
        raw_sql = f"""
            SELECT
                strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
                AVG(rssi_dbm) as avg_rssi_dbm,
                COUNT(*) as observation_count
            FROM bt_devices
            WHERE {tf_clause} AND timestamp >= ? AND device_addr = ?
              AND {BT_RAW_NOT_ROLLED_UP.format(r="bt_devices")}
            GROUP BY hour
        """
        raw_params: list[Any] = list(tf_params) + [cutoff, device_addr]

        # -- Hourly aggregate query --
        hourly_sql = f"""
            SELECT
                hour,
                SUM(observation_count * avg_rssi_dbm) / SUM(observation_count) as avg_rssi_dbm,
                SUM(observation_count) as observation_count
            FROM bt_devices_hourly
            WHERE {tf_clause} AND hour >= ? AND device_addr = ?
            GROUP BY hour
        """
        h_params: list[Any] = list(tf_params) + [cutoff_hour, device_addr]

        with self._ctx.read_snapshot() as conn:
            raw_rows = conn.execute(raw_sql, raw_params).fetchall()
            hourly_rows = conn.execute(hourly_sql, h_params).fetchall()

        # Merge by hour -- hourly first so raw can override
        merged: dict[str, dict[str, Any]] = {}

        for r in hourly_rows:
            h = dict(r)
            hour = h["hour"]
            merged[hour] = {
                "hour": hour,
                "avg_rssi_dbm": h.get("avg_rssi_dbm") or 0.0,
                "observation_count": h["observation_count"] or 0,
                "_h_obs": h["observation_count"] or 0,
                "_h_rssi_sum": (h.get("avg_rssi_dbm") or 0.0)
                * (h["observation_count"] or 0),
            }

        for r in raw_rows:
            d = dict(r)
            hour = d["hour"]
            if hour in merged:
                m = merged[hour]
                raw_obs = d["observation_count"]
                raw_rssi = (d.get("avg_rssi_dbm") or 0.0) * raw_obs
                total = raw_obs + m["_h_obs"]
                m["observation_count"] = total
                if total > 0:
                    m["avg_rssi_dbm"] = (raw_rssi + m["_h_rssi_sum"]) / total
            else:
                merged[hour] = {
                    "hour": hour,
                    "avg_rssi_dbm": d.get("avg_rssi_dbm") or 0.0,
                    "observation_count": d["observation_count"],
                }

        result = []
        for hour in sorted(merged):
            entry = merged[hour]
            entry.pop("_h_obs", None)
            entry.pop("_h_rssi_sum", None)
            entry["avg_rssi_dbm"] = round(entry["avg_rssi_dbm"], 1)
            result.append(entry)

        self._ctx.cache.put(cache_key, result, ttl=12.0)
        return result

    # ------------------------------------------------------------------
    # Hourly aggregation
    # ------------------------------------------------------------------

    def aggregate_bt_hourly(
        self, cutoff_hours: int = 2, *, before: str | None = None
    ) -> int:
        """Roll up raw bt_devices into hourly summaries.

        Aggregates bt_devices rows older than *cutoff_hours* into
        ``bt_devices_hourly``.  Uses INSERT OR REPLACE on the unique
        ``(hour, device_addr, node_id)`` index so re-runs are idempotent.
        A stored row is never replaced by one computed from fewer
        observations: part of that hour's raw rows are gone.

        Parameters
        ----------
        cutoff_hours : int
            Only aggregate rows whose timestamp is older than this
            many hours ago.
        before : str or None
            Aggregate the rows below this timestamp instead.  The caller
            that purges the raw rows next passes the same cut-off to both
            (see ``storage.base.whole_hours_before``).

        Returns
        -------
        int
            Number of aggregate rows written.
        """
        cutoff = (
            before
            or (datetime.now(timezone.utc) - timedelta(hours=cutoff_hours)).isoformat()
        )

        sql = """
            INSERT OR REPLACE INTO bt_devices_hourly
                (hour, device_addr, device_name, device_type, device_class,
                 manufacturer, vendor, node_id,
                 avg_rssi_dbm, min_rssi_dbm, max_rssi_dbm,
                 observation_count, service_uuids_json, tenant_id)
            SELECT * FROM (
            SELECT
                strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
                device_addr,
                MAX(device_name) as device_name,
                MAX(device_type) as device_type,
                MAX(device_class) as device_class,
                MAX(manufacturer) as manufacturer,
                MAX(vendor) as vendor,
                node_id,
                AVG(rssi_dbm) as avg_rssi_dbm,
                MIN(rssi_dbm) as min_rssi_dbm,
                MAX(rssi_dbm) as max_rssi_dbm,
                COUNT(*) as observation_count,
                '[' || COALESCE(
                    GROUP_CONCAT(DISTINCT CASE WHEN service_uuids != '[]' THEN service_uuids END),
                    ''
                ) || ']' as service_uuids_json,
                tenant_id
            FROM bt_devices
            WHERE timestamp < ? AND +tenant_id = ?
            GROUP BY hour, device_addr, node_id
            ) AS fresh
            WHERE NOT EXISTS (
                SELECT 1 FROM bt_devices_hourly AS stored
                WHERE stored.hour = fresh.hour
                  AND stored.device_addr = fresh.device_addr
                  AND stored.node_id = fresh.node_id
                  AND stored.observation_count > fresh.observation_count
            )
        """

        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(sql, [cutoff, self._ctx.tenant_id])
        self._ctx.cache.invalidate()
        count = cursor.rowcount
        if count > 0:
            logger.info("Aggregated %d bt hourly buckets", count)
        return count

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    def cleanup_bt_devices(
        self, max_age_hours: int = 4, *, before: str | None = None
    ) -> int:
        """Delete Bluetooth device rows older than *max_age_hours*.

        Parameters
        ----------
        max_age_hours : int
            Maximum age in hours for raw device rows.
        before : str or None
            Delete the rows below this timestamp instead.

        Returns
        -------
        int
            Number of rows deleted.
        """
        cutoff = (
            before
            or (datetime.now(timezone.utc) - timedelta(hours=max_age_hours)).isoformat()
        )

        tf_clause, tf_params = self._ctx.tenant_filter()
        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(
                f"DELETE FROM bt_devices WHERE +{tf_clause} AND timestamp < ?",
                tf_params + [cutoff],
            )
        self._ctx.cache.invalidate()
        deleted = cursor.rowcount
        if deleted > 0:
            logger.info(
                "Cleaned up %d bt device rows older than %s",
                deleted,
                cutoff,
            )
        return deleted

    def cleanup_bt_hourly(self, max_age_days: int = 30) -> int:
        """Delete hourly Bluetooth summaries older than *max_age_days*.

        Parameters
        ----------
        max_age_days : int
            Maximum age in days for hourly summary rows.

        Returns
        -------
        int
            Number of rows deleted.
        """
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=max_age_days)
        ).isoformat()[:19]  # Truncate to match hour format YYYY-MM-DDTHH:00:00

        tf_clause, tf_params = self._ctx.tenant_filter()
        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(
                f"DELETE FROM bt_devices_hourly WHERE {tf_clause} AND hour < ?",
                tf_params + [cutoff],
            )
        self._ctx.cache.invalidate()
        deleted = cursor.rowcount
        if deleted > 0:
            logger.info(
                "Cleaned up %d bt hourly summaries older than %d days",
                deleted,
                max_age_days,
            )
        return deleted
