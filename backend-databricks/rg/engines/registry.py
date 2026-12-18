"""Which Engine serves a given data source. Three data-plane engine types today - Databricks SQL over
Unity Catalog (the original, always-available one), plus Snowflake and Postgres as external data-plane
options (rg/engines/snowflake.py, rg/engines/postgres.py) - cached per source_id like v03's registry.py
did for its own dynamic sources.

Every non-Databricks engine is imported lazily, inside its own branch below, specifically so a missing
optional dependency (snowflake-connector-python isn't installed, say) can only ever break a lookup for
THAT source type - importing this module, and every DATABRICKS lookup through it, stays unaffected
either way. See each engine module's own docstring for field mapping, dialect notes and current status.

Cached like scope.index() - a request may ask many times."""
from __future__ import annotations

import threading
import time

from .. import db
from .base import Engine
from .databricks import DatabricksEngine

_lock = threading.Lock()
_cache: dict = {"t": 0.0, "by_source": None}
_dynamic: dict[int, Engine] = {}

ENGINE_TYPES = ("DATABRICKS", "SNOWFLAKE", "POSTGRES")


def _load() -> dict[int, dict]:
    return {r["source_id"]: r for r in db.query(
        "SELECT source_id, source_type, host, port, service_name, schema_name, database_name, "
        "username, password FROM rg_data_source")}


def _build(row: dict) -> Engine:
    t = row["source_type"]
    if t == "DATABRICKS":
        return DatabricksEngine(row["host"], row["service_name"], row["password"], row["username"])
    if t == "SNOWFLAKE":
        from .snowflake import SnowflakeEngine
        return SnowflakeEngine(row["host"], row["service_name"], row["database_name"], row["schema_name"],
                               row["username"], row["password"])
    if t == "POSTGRES":
        from .postgres import PostgresEngine
        return PostgresEngine(row["host"], row["port"], row["service_name"], row["schema_name"],
                              row["username"], row["password"])
    raise ValueError(f"No engine registered for source type {t!r} (known types: {', '.join(ENGINE_TYPES)})")


def for_source(source_id: int) -> Engine:
    with _lock:
        if _cache["by_source"] is None or time.time() - _cache["t"] > 5.0:
            _cache["by_source"], _cache["t"] = _load(), time.time()
        by_source = _cache["by_source"]
    row = by_source.get(source_id)
    if row is None:
        raise ValueError(f"Data source {source_id} not found")
    with _lock:
        if source_id not in _dynamic:
            _dynamic[source_id] = _build(row)
        return _dynamic[source_id]


def invalidate() -> None:
    with _lock:
        _cache["by_source"] = None
