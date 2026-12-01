"""Aircraft tracking API endpoints (ADS-B / UAT)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from sigrift.bridge.dependencies import (
    Role,
    enforce_node_binding,
    read_json_body,
    require_role,
)
from sigrift.bridge.storage.aircraft import (
    ICAO_RE,
    MAX_ACTIVE_AGE_SECONDS,
    MAX_ACTIVE_AIRCRAFT,
    MAX_POSITIONS_PER_REQUEST,
    MAX_TRAIL_HOURS,
    MAX_TRAIL_POINTS,
    AircraftPosition,
)
from sigrift.bridge.utils import get_detection_store
from sigrift.lib.shiny.models import _validate_id

logger = logging.getLogger(__name__)

router = APIRouter()

_get_detection_store = get_detection_store


class AircraftIngest(BaseModel):
    """Body of ``POST /api/aircraft/``.

    ``{"node_id": ..., "positions": [...]}``.  Also accepted: one position
    sent as the body itself (``icao_address`` at the top), and positions
    that each name the same ``node_id`` with none at the top.  A position
    that names another node than the request is refused.
    """

    model_config = {"extra": "ignore"}

    node_id: str
    positions: list[AircraftPosition] = Field(max_length=MAX_POSITIONS_PER_REQUEST)

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_id(v, "node_id")

    @model_validator(mode="before")
    @classmethod
    def _one_node(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        if "positions" not in data and "icao_address" in data:
            data = {"node_id": data.get("node_id"), "positions": [data]}
        positions = data.get("positions")
        if not isinstance(positions, list):
            return data
        node_id = data.get("node_id")
        if node_id is None:
            # Only text node_ids name a node; any other value is refused by
            # the position's own node_id check.
            named = {
                p["node_id"]
                for p in positions
                if isinstance(p, dict) and isinstance(p.get("node_id"), str)
            }
            if len(named) == 1:
                node_id = named.pop()
        if not isinstance(node_id, str):
            return data
        stamped: list[Any] = []
        for index, pos in enumerate(positions):
            if isinstance(pos, dict):
                if pos.get("node_id") not in (None, node_id):
                    raise ValueError(
                        f"positions[{index}].node_id differs from the request's node_id"
                    )
                pos = {**pos, "node_id": node_id}
            stamped.append(pos)
        return {**data, "node_id": node_id, "positions": stamped}


@router.get("/")
async def list_active_aircraft(
    request: Request,
    max_age: int = Query(
        300,
        ge=1,
        le=MAX_ACTIVE_AGE_SECONDS,
        description=f"Max age in seconds (1 to {MAX_ACTIVE_AGE_SECONDS})",
    ),
    limit: int = Query(
        MAX_ACTIVE_AIRCRAFT,
        ge=1,
        le=MAX_ACTIVE_AIRCRAFT,
        description="Most aircraft returned, most recently heard first "
        f"(1 to {MAX_ACTIVE_AIRCRAFT})",
    ),
    _key_id: str = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    """List currently active aircraft, most recently heard first.

    At most *limit* aircraft; ``truncated`` is true when more were heard.
    """
    store = _get_detection_store(request)
    aircraft_store = getattr(store, "_aircraft", None)
    if aircraft_store is None:
        return {"aircraft": [], "count": 0, "truncated": False}

    aircraft = await asyncio.to_thread(
        aircraft_store.get_active_aircraft,
        max_age_seconds=max_age,
        limit=limit + 1,
    )
    truncated = len(aircraft) > limit
    aircraft = aircraft[:limit]
    return {"aircraft": aircraft, "count": len(aircraft), "truncated": truncated}


@router.post("/")
async def ingest_aircraft(
    request: Request,
    _key_id: str = Depends(require_role(Role.SENSOR)),
) -> dict[str, Any]:
    """Store aircraft positions from an edge node's ADS-B / UAT decoder.

    Who may write is the rule of the other node-scoped ingest routes: the
    credential must be allowed to act as ``node_id``
    (:func:`enforce_node_binding`), and every position is stored as that
    node's.  The body is read after authentication (gzip accepted, 1 MB);
    a body that is not valid JSON is a 400, and one with an invalid
    position a 422 that stores nothing.
    """
    payload = await read_json_body(request)
    try:
        body = AircraftIngest.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.errors(
                include_url=False, include_input=False, include_context=False
            ),
        ) from None
    await enforce_node_binding(request, _key_id, body.node_id)

    store = _get_detection_store(request)
    aircraft_store = getattr(store, "_aircraft", None)
    if aircraft_store is None:
        return {"inserted": 0}

    ids = await asyncio.to_thread(aircraft_store.insert_positions, body.positions)
    return {"inserted": len(ids)}


@router.get("/stats")
async def get_aircraft_stats(
    request: Request,
    _key_id: str = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    """Get aircraft tracking statistics."""
    store = _get_detection_store(request)
    aircraft_store = getattr(store, "_aircraft", None)
    if aircraft_store is None:
        return {"total_active": 0, "by_source": {}}

    return await asyncio.to_thread(aircraft_store.get_stats)


@router.get("/{icao}/trail")
async def get_aircraft_trail(
    request: Request,
    icao: str,
    hours: int = Query(
        1,
        ge=1,
        le=MAX_TRAIL_HOURS,
        description=f"Hours of trail history (1 to {MAX_TRAIL_HOURS})",
    ),
    _key_id: str = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    """Get position history for a single aircraft, oldest first.

    At most :data:`MAX_TRAIL_POINTS` positions, the newest; ``truncated``
    is true when the window held more.
    """
    if not ICAO_RE.fullmatch(icao):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="icao must be 6 hex digits",
        )
    icao = icao.upper()
    store = _get_detection_store(request)
    aircraft_store = getattr(store, "_aircraft", None)
    if aircraft_store is None:
        return {"trail": []}

    trail = await asyncio.to_thread(
        aircraft_store.get_aircraft_history,
        icao,
        hours=hours,
        limit=MAX_TRAIL_POINTS + 1,
    )
    truncated = len(trail) > MAX_TRAIL_POINTS
    if truncated:
        trail = trail[-MAX_TRAIL_POINTS:]
    return {
        "icao_address": icao,
        "trail": trail,
        "count": len(trail),
        "truncated": truncated,
    }
