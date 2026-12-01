"""Aircraft tracking sub-store for ADS-B and UAT detections.

Every position is checked before it is stored (:class:`AircraftPosition`),
whoever sends it: ``POST /api/aircraft/`` or an ADS-B message in an edge's
detection batch.  A stored row holds numbers in range where the dashboard
expects numbers, and a time at most :data:`MAX_FUTURE_SKEW` ahead of the
bridge's clock.  Rows stored before that check existed (v0.1.0) can hold
anything: the reads skip a row whose numeric columns hold something else,
or which is dated ahead of the clock, and :meth:`AircraftStore.cleanup_stale`,
which the periodic cleanup runs, deletes those rows with the expired ones.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    Strict,
    ValidationError,
    field_validator,
)

from sigrift.lib.shiny.models import _validate_id

logger = logging.getLogger(__name__)

#: How far ahead of the bridge's clock a position may be dated: the clock
#: skew between hosts that the gateway allows a detection
#: (``MAX_FUTURE_SKEW`` in ``sigrift-gateway-core/src/ingest/validate.rs``).
#: A later position is refused, not clamped: its time is wrong, and a
#: position kept with a made-up time would be shown as current.
MAX_FUTURE_SKEW = timedelta(minutes=5)

#: Positions are kept this many hours; the periodic cleanup deletes older
#: ones (:meth:`AircraftStore.cleanup_stale`).
RETENTION_HOURS = 24
#: Largest ``max_age`` (seconds) of ``GET /api/aircraft/``: the retention.
MAX_ACTIVE_AGE_SECONDS = RETENTION_HOURS * 3600
#: Largest ``hours`` of ``GET /api/aircraft/{icao}/trail``: the retention.
MAX_TRAIL_HOURS = RETENTION_HOURS
#: Most positions one ``POST /api/aircraft/`` may carry.
MAX_POSITIONS_PER_REQUEST = 500
#: Most aircraft one ``GET /api/aircraft/`` returns (the most recently
#: heard first).
MAX_ACTIVE_AIRCRAFT = 1000
#: Most positions one ``GET /api/aircraft/{icao}/trail`` returns (the
#: newest).
MAX_TRAIL_POINTS = 5000
#: Rows one :meth:`AircraftStore.cleanup_stale` statement deletes at most;
#: it repeats until a batch comes back short.
CLEANUP_BATCH_ROWS = 10_000

#: A 24-bit ICAO aircraft address as the decoders write it: 6 hex digits
#: (``hex`` of readsb / dump1090, ``adsb_decoder``, ``uat_decoder``).
#: Stored in upper case.
ICAO_RE = re.compile(r"[0-9A-Fa-f]{6}")
#: A Mode A code: 4 octal digits.
_SQUAWK_RE = re.compile(r"[0-7]{4}")
#: The receiver or message type (``adsb``, ``uat``, ``mlat``, ...).
_SOURCE_RE = re.compile(r"[a-zA-Z0-9_.-]{1,32}")
#: A flight identification: at most 8 printable ASCII characters (the
#: length ADS-B and UAT encode).
_CALLSIGN_RE = re.compile(r"[\x20-\x7e]{1,8}")

#: Each numeric column and the range (inclusive) a stored value must be in.
#: Altitude: Mode S encodes -1,000 to 126,750 ft and UAT -1,000 to
#: 101,350 ft.  Speed: the supersonic ADS-B velocity subtype reaches 4,088 kt.
NUMERIC_RANGES: dict[str, tuple[float, float]] = {
    "lat": (-90.0, 90.0),
    "lon": (-180.0, 180.0),
    "altitude_ft": (-2_000.0, 130_000.0),
    "velocity_kts": (0.0, 5_000.0),
    "heading_deg": (0.0, 360.0),
    "rssi_dbm": (-200.0, 50.0),
}

#: True for a row whose numeric columns each hold NULL or a number in its
#: range.  Rows written before positions were checked may hold text there
#: ("51.5N"), which the dashboard cannot format.
_NUMBERS_OK_SQL = " AND ".join(
    f"({col} IS NULL OR (typeof({col}) IN ('integer', 'real') "
    f"AND {col} BETWEEN {lo!r} AND {hi!r}))"
    for col, (lo, hi) in NUMERIC_RANGES.items()
)

#: A number from JSON: an int or a float, never a bool or a string.
_Number = Annotated[float, Strict()]


def _number_field(column: str, *aliases: str) -> Any:
    lo, hi = NUMERIC_RANGES[column]
    alias = AliasChoices(column, *aliases) if aliases else None
    return Field(default=None, ge=lo, le=hi, validation_alias=alias)


class AircraftPosition(BaseModel):
    """One aircraft position report, checked before it is stored.

    Field names are the store's.  ``latitude``, ``longitude`` and
    ``ground_speed_kt`` are accepted for ``lat``, ``lon`` and
    ``velocity_kts``: the edge's ADS-B decoder (``rf_scan.try_adsb_decode``)
    sends those names.  ``altitude_ft`` ``"ground"`` (readsb's
    ``alt_baro`` for an aircraft on the ground) is stored as unknown.  Other
    keys are ignored.
    """

    model_config = {"extra": "ignore", "allow_inf_nan": False}

    icao_address: str
    node_id: str
    callsign: str | None = None
    source: str = "adsb"
    lat: _Number | None = _number_field("lat", "latitude")
    lon: _Number | None = _number_field("lon", "longitude")
    altitude_ft: _Number | None = _number_field("altitude_ft")
    velocity_kts: _Number | None = _number_field("velocity_kts", "ground_speed_kt")
    heading_deg: _Number | None = _number_field("heading_deg")
    squawk: str | None = None
    rssi_dbm: _Number | None = _number_field("rssi_dbm")
    #: When the position was received; the time it is stored when omitted.
    timestamp: datetime | None = None

    @field_validator("icao_address")
    @classmethod
    def _check_icao(cls, v: str) -> str:
        if not ICAO_RE.fullmatch(v):
            raise ValueError("icao_address must be 6 hex digits")
        return v.upper()

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_id(v, "node_id")

    @field_validator("callsign", mode="before")
    @classmethod
    def _check_callsign(cls, v: Any) -> Any:
        if not isinstance(v, str):
            return v  # None, or refused by the str check
        v = v.strip()
        if not v:
            return None
        if not _CALLSIGN_RE.fullmatch(v):
            raise ValueError("callsign must be at most 8 printable ASCII characters")
        return v

    @field_validator("source", mode="before")
    @classmethod
    def _check_source(cls, v: Any) -> Any:
        if v is None:
            return "adsb"
        if isinstance(v, str) and not _SOURCE_RE.fullmatch(v):
            raise ValueError("source must match [a-zA-Z0-9_.-]{1,32}")
        return v

    @field_validator("squawk", mode="before")
    @classmethod
    def _check_squawk(cls, v: Any) -> Any:
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 7777:
            v = f"{v:04d}"
        if isinstance(v, str) and not _SQUAWK_RE.fullmatch(v):
            raise ValueError("squawk must be 4 octal digits")
        return v

    @field_validator("altitude_ft", mode="before")
    @classmethod
    def _ground_is_unknown(cls, v: Any) -> Any:
        return None if v == "ground" else v

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp(cls, v: datetime | None) -> datetime | None:
        if v is None:
            return None
        if v.tzinfo is None:
            # No offset: UTC, as the gateway reads it.
            v = v.replace(tzinfo=timezone.utc)
        try:
            v = v.astimezone(timezone.utc)
        except OverflowError:
            raise ValueError("timestamp is out of range") from None
        if v - datetime.now(timezone.utc) > MAX_FUTURE_SKEW:
            raise ValueError(
                "timestamp is more than 5 minutes ahead of the bridge's clock"
            )
        return v


def rejection_summary(exc: ValidationError) -> str:
    """Why a position was refused, without the values it held (for logs)."""
    return "; ".join(
        f"{'.'.join(str(part) for part in err['loc']) or 'position'}: {err['msg']}"
        for err in exc.errors(
            include_url=False, include_input=False, include_context=False
        )
    )


class AircraftStore:
    """Sub-store for aircraft position tracking.

    Parameters
    ----------
    ctx : SharedContext
        Shared infrastructure (connection, write lock, cache).
    """

    def __init__(self, ctx) -> None:
        from sigrift.bridge.storage.base import SharedContext

        self._ctx: SharedContext = ctx

    def insert_position(self, track_data: dict | AircraftPosition) -> int:
        """Check and insert one aircraft position report.

        Parameters
        ----------
        track_data : dict or AircraftPosition
            Keys: icao_address, node_id (required), callsign, source, lat,
            lon, altitude_ft, velocity_kts, heading_deg, squawk, rssi_dbm,
            timestamp (see :class:`AircraftPosition`).  The row's tenant is
            the store's own (its ``SharedContext``); a ``tenant_id`` in
            *track_data* is ignored, since positions come from edge nodes.

        Returns
        -------
        int
            Row ID of the inserted record.

        Raises
        ------
        pydantic.ValidationError
            (a ``ValueError``) when *track_data* is not a valid position;
            nothing is stored.
        """
        return self.insert_positions([track_data])[0]

    def insert_positions(
        self, positions: Iterable[dict | AircraftPosition]
    ) -> list[int]:
        """Check and insert positions in one transaction: all or none.

        Raises :class:`pydantic.ValidationError` (a ``ValueError``) when
        any position is invalid, before anything is stored.  Returns the
        new row ids.
        """
        checked = [
            p if isinstance(p, AircraftPosition) else AircraftPosition.model_validate(p)
            for p in positions
        ]
        now = datetime.now(timezone.utc).isoformat()
        ids: list[int] = []
        with self._ctx.write_transaction() as conn:
            for p in checked:
                cursor = conn.execute(
                    """INSERT INTO aircraft_tracks
                       (icao_address, callsign, source, lat, lon, altitude_ft,
                        velocity_kts, heading_deg, squawk, rssi_dbm, node_id,
                        timestamp, tenant_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        p.icao_address,
                        p.callsign,
                        p.source,
                        p.lat,
                        p.lon,
                        p.altitude_ft,
                        p.velocity_kts,
                        p.heading_deg,
                        p.squawk,
                        p.rssi_dbm,
                        p.node_id,
                        p.timestamp.isoformat() if p.timestamp else now,
                        self._ctx.tenant_id,
                    ),
                )
                ids.append(cursor.lastrowid)
        return ids

    @staticmethod
    def _latest() -> str:
        """The latest timestamp a read accepts: now plus the allowed skew."""
        return (datetime.now(timezone.utc) + MAX_FUTURE_SKEW).isoformat()

    def get_active_aircraft(
        self,
        max_age_seconds: int = 300,
        tenant_id: str | None = None,
        limit: int = MAX_ACTIVE_AIRCRAFT,
    ) -> list[dict]:
        """Get aircraft with recent position updates.

        Rows dated ahead of the clock, or holding a non-number in a numeric
        column, are skipped (see the module docstring).

        Parameters
        ----------
        max_age_seconds : int
            Maximum age of position updates to include.
        tenant_id : str or None
            Tenant filter; defaults to context tenant.
        limit : int
            Most aircraft returned: the *limit* most recently heard.
        """
        tid = tenant_id or self._ctx.tenant_id
        conn = self._ctx.get_conn()
        cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)
        ).isoformat()
        rows = conn.execute(
            f"""SELECT icao_address, callsign, source, lat, lon, altitude_ft,
                      velocity_kts, heading_deg, squawk, rssi_dbm, node_id,
                      MAX(timestamp) as last_seen
               FROM aircraft_tracks
               WHERE tenant_id = ? AND timestamp >= ? AND timestamp <= ?
                 AND {_NUMBERS_OK_SQL}
               GROUP BY icao_address
               ORDER BY last_seen DESC
               LIMIT ?""",
            (tid, cutoff, self._latest(), max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_aircraft_history(
        self,
        icao_address: str,
        hours: int = 1,
        tenant_id: str | None = None,
        limit: int = MAX_TRAIL_POINTS,
    ) -> list[dict]:
        """Get position trail for a single aircraft, oldest first.

        Skips the rows :meth:`get_active_aircraft` skips.

        Parameters
        ----------
        icao_address : str
            ICAO 24-bit hex address.
        hours : int
            Lookback window in hours.
        tenant_id : str or None
            Tenant filter; defaults to context tenant.
        limit : int
            Most positions returned: the *limit* newest.
        """
        tid = tenant_id or self._ctx.tenant_id
        conn = self._ctx.get_conn()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        rows = conn.execute(
            f"""SELECT lat, lon, altitude_ft, velocity_kts, heading_deg,
                      rssi_dbm, timestamp
               FROM aircraft_tracks
               WHERE icao_address = ? AND tenant_id = ?
                 AND timestamp >= ? AND timestamp <= ?
                 AND {_NUMBERS_OK_SQL}
               ORDER BY timestamp DESC, id DESC
               LIMIT ?""",
            (icao_address, tid, cutoff, self._latest(), max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def get_stats(self, tenant_id: str | None = None) -> dict:
        """Get aircraft tracking statistics for the last 5 minutes.

        Counts the rows :meth:`get_active_aircraft` reads.
        """
        tid = tenant_id or self._ctx.tenant_id
        conn = self._ctx.get_conn()
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        where = (
            f"WHERE tenant_id = ? AND timestamp >= ? AND timestamp <= ? "
            f"AND {_NUMBERS_OK_SQL}"
        )
        params = (tid, cutoff, self._latest())

        by_source = conn.execute(
            f"""SELECT source, COUNT(DISTINCT icao_address)
               FROM aircraft_tracks
               {where}
               GROUP BY source""",
            params,
        ).fetchall()

        total = conn.execute(
            f"SELECT COUNT(DISTINCT icao_address) FROM aircraft_tracks {where}",
            params,
        ).fetchone()[0]

        return {
            "total_active": total,
            "by_source": {r[0]: r[1] for r in by_source},
        }

    def cleanup_stale(
        self,
        max_age_hours: int = RETENTION_HOURS,
        tenant_id: str | None = None,
    ) -> int:
        """Remove old aircraft tracks, and the rows the reads skip.

        Deletes the rows older than *max_age_hours*, the rows dated more
        than :data:`MAX_FUTURE_SKEW` ahead of the clock, and the rows with
        a non-number (or a number out of range) in a numeric column.  The
        periodic cleanup runs it with the default retention.

        Parameters
        ----------
        max_age_hours : int
            Maximum age before deletion.
        tenant_id : str or None
            Tenant filter; defaults to context tenant.

        Returns
        -------
        int
            Number of rows deleted.
        """
        tid = tenant_id or self._ctx.tenant_id
        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        ).isoformat()
        latest = self._latest()
        total_deleted = 0
        # In batches, like the other large-table cleanups: the first run
        # after an upgrade may meet a backlog that was never pruned, and
        # one big DELETE would hold the write lock and grow the WAL.
        while True:
            with self._ctx.write_transaction() as conn:
                cursor = conn.execute(
                    f"""DELETE FROM aircraft_tracks WHERE rowid IN (
                       SELECT rowid FROM aircraft_tracks
                       WHERE tenant_id = ?
                         AND (timestamp < ? OR timestamp > ?
                              OR NOT ({_NUMBERS_OK_SQL}))
                       LIMIT ?)""",
                    (tid, cutoff, latest, CLEANUP_BATCH_ROWS),
                )
            deleted = cursor.rowcount
            total_deleted += deleted
            if deleted < CLEANUP_BATCH_ROWS:
                break
        return total_deleted
