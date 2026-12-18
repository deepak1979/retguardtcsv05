"""Live connection testing for newly-registered data sources.

Three connector types today: Databricks (the original, always-available data plane) plus Snowflake and
Postgres as external data-plane options (rg/engines/snowflake.py, rg/engines/postgres.py) - the control
plane (Lakebase, every RG_* table, this whole app's own logic) never moves regardless of which of these
governs a given source; see rg/engines/base.py's docstring for why that split is safe to extend this way.

Credentials are stored in RG_DATA_SOURCE.password in plain text, same local/demo-only caveat v03/v04
carried: do not reuse this pattern for a real deployment without encryption-at-rest or a secrets manager.

`schema_label`/`database_label` are additive, optional UI hints - present only on a connector type that
needs that extra field (Snowflake needs both; Postgres needs schema_label only; Databricks needs neither,
exactly as before this file changed) - the Angular "Add a data source" form shows a field only when the
selected connector type sets its label, so Databricks' own layout is pixel-identical to before.
"""
from __future__ import annotations

CONNECTOR_TYPES = [
    {"code": "DATABRICKS", "label": "Databricks", "default_port": 443, "service_label": "HTTP path", "live": True,
     "host_label": "Server hostname", "username_label": "Catalog.Schema (e.g. retentionguard_v04.insurance_v04)",
     "password_label": "Access token (PAT)"},
    {"code": "SNOWFLAKE", "label": "Snowflake", "default_port": 443, "service_label": "Warehouse", "live": True,
     "host_label": "Account identifier (e.g. xy12345 or orgname-accountname)",
     "schema_label": "Schema", "database_label": "Database",
     "username_label": "Username", "password_label": "Password"},
    {"code": "POSTGRES", "label": "Postgres", "default_port": 5432, "service_label": "Database", "live": True,
     "host_label": "Server hostname", "schema_label": "Schema",
     "username_label": "Username", "password_label": "Password"},
]


def _databricks_test(host: str, http_path: str, catalog_schema: str, access_token: str) -> dict:
    from .engines.databricks import test_connection as _test
    return _test(host, http_path, catalog_schema, access_token)


def _snowflake_test(host: str, warehouse: str | None, database: str | None, schema: str | None,
                    username: str | None, password: str | None) -> dict:
    from .engines.snowflake import test_connection as _test
    return _test(host, warehouse, database, schema, username, password)


def _postgres_test(host: str, port: int | None, database: str | None, schema: str | None,
                   username: str | None, password: str | None) -> dict:
    from .engines.postgres import test_connection as _test
    return _test(host, port, database, schema, username, password)


def test_connection(source_type: str, host: str | None, port: int | None, service_name: str | None,
                     username: str | None, password: str | None,
                     schema_name: str | None = None, database_name: str | None = None) -> dict:
    """{"ok": bool, "message": str, "detail": str|None}. Never raises - any failure (bad credentials,
    unreachable host, missing optional driver package) comes back as ok=False with a human-readable
    message - see each engine's own test_connection() for the per-type failure handling."""
    if source_type == "DATABRICKS":
        if not (host and service_name and username and password):
            return {"ok": False, "message": "Server hostname, HTTP path, Catalog.Schema and access token "
                                            "are all required.", "detail": None}
        return _databricks_test(host, service_name, username, password)
    if source_type == "SNOWFLAKE":
        return _snowflake_test(host, service_name, database_name, schema_name, username, password)
    if source_type == "POSTGRES":
        return _postgres_test(host, port, service_name, schema_name, username, password)
    label = next((t["label"] for t in CONNECTOR_TYPES if t["code"] == source_type), source_type)
    return {"ok": False, "detail": None,
            "message": f"{label} connections aren't supported in this app."}
