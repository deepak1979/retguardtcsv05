"""Generic Postgres engine for a dynamically-added source (rg/connectors.py's "Add a data source" flow) -
a second, external data-plane option alongside Databricks (and rg/engines/snowflake.py). Control plane
(RG_* tables, also Postgres - but Lakebase, via rg/db.py's own separate pool) is completely unaffected
by this module - see base.py's docstring: an Engine only ever touches SOURCE tables, never RG_*. This
module never imports rg/db.py and rg/db.py never imports this one; the two Postgres connections (this
source's, and Lakebase's) are deliberately kept independent even though they speak the same wire
protocol, so a problem with one can never take down the other.

STATUS: built against the `psycopg` v3 driver already vendored for Lakebase (no new dependency), and
documented ANSI/Postgres SQL - not yet exercised against a live external Postgres instance (no test
access at the time this was written - see RETENTIONGUARD_V4_STATUS.md). Verify each dialect primitive
below for real before trusting it with anything beyond a connection test and a METADATA-only discovery.

Field reuse on RG_DATA_SOURCE (mirrors rg/engines/databricks.py's own mapping comment) - Postgres is a
two-level namespace (database, already selected at connect time, then schema.table) same depth as
Databricks' catalog.schema, so it fits the pre-existing columns exactly with no new column needed:
    host         -> server hostname
    port         -> TCP port (really used here, unlike Databricks - default 5432)
    service_name -> database name
    schema_name  -> schema (set as the connection's search_path, so bare table names in every other
                    rg/* module - remediation.py, snapshot.py, catalog.py - resolve without this engine
                    needing to rewrite them)
    username     -> login role
    password     -> login password

No classifier pushdown in this first pass (rg/scanner.py's _pushdown_score_column() only attempts it for
engine.name in ("DATABRICKS", "SNOWFLAKE") - a Postgres source always falls back to pulling sample rows
back and scoring them locally in Python, the same safe path every classifier already supports). Adding
it later means writing the same three SQL functions (rg_is_email / rg_is_luhn_valid / rg_is_luhn_valid_flex)
as plpgsql under a per-database "rg_governance" schema and adding "POSTGRES" to that allow-list and to
rg/scanner.py's _REGEX_OP - deliberately left out here to keep this first, unverified pass smaller.

hash_hex() needs the `pgcrypto` extension (for digest()/encode()) - _open() tries to CREATE EXTENSION IF
NOT EXISTS pgcrypto once per connection and swallows a permission failure rather than blocking the
connection; if the connecting role can't create extensions, ask a Postgres superuser to run
`CREATE EXTENSION IF NOT EXISTS pgcrypto;` once on that database before using MASK/ANONYMIZE actions
against it (discovery, scanning and DELETE/ARCHIVE actions never need it)."""
from __future__ import annotations

import contextlib
import re
import threading
from typing import Iterator

from .. import config
from .base import Engine

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")
_BIND = re.compile(r":(\w+)")


def _translate(sql: str, params: dict | None) -> tuple[str, dict | None]:
    """':name' -> '%(name)s' (psycopg's native pyformat style) - identical shim to rg/db.py's own
    _translate(), duplicated rather than imported so this engine stays a self-contained module per
    base.py's "adding a second engine means writing one more module here" design, with zero coupling
    to the control-plane db module. Escapes a literal '%' first so it survives psycopg's substitution;
    never pass Postgres's '::' cast operator through this engine - use CAST(x AS type) instead."""
    s = sql.replace("%", "%%")
    s = _BIND.sub(lambda m: f"%({m.group(1)})s", s)
    return s, (params or None)


class PostgresEngine(Engine):
    name = "POSTGRES"

    def __init__(self, host: str, port: int | None, database: str, schema: str, user: str, password: str):
        if not (host and database and schema and user):
            raise ValueError("Postgres source needs Server hostname, Database, Schema and Username all "
                             "filled in.")
        self._host = host
        self._port = port or 5432
        self._database = database
        self._schema = schema
        self._user = user
        self._password = password
        self._conn = None
        self._lock = threading.Lock()

    @property
    def database(self) -> str:
        return self._database

    @property
    def schema(self) -> str:
        return self._schema

    def _conninfo(self) -> str:
        return (f"host={self._host} port={self._port} dbname={self._database} user={self._user} "
                f"password={self._password} options='-c search_path={self._schema}'")

    def _open(self):
        import psycopg
        conn = psycopg.connect(self._conninfo(), autocommit=True)
        try:
            with conn.cursor() as cur:
                cur.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        except Exception:
            conn.rollback()   # role can't CREATE EXTENSION - hash_hex() will fail later, nothing else does
        return conn

    @contextlib.contextmanager
    def _connection(self) -> Iterator:
        with self._lock:
            if self._conn is None:
                self._conn = self._open()
            c = self._conn
        try:
            yield c
        except Exception:
            with self._lock:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
            raise

    def query(self, sql, params=None, conn=None):
        s, p = _translate(sql, params)

        def run(c):
            with c.cursor() as cur:
                cur.execute(s, p)
                if cur.description is None:
                    return []
                cols = [d.name for d in cur.description]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        if conn is not None:
            return run(conn)
        with self._connection() as c:
            return run(c)

    def scalar(self, sql, params=None, conn=None):
        rows = self.query(sql, params, conn)
        if not rows:
            return None
        return next(iter(rows[0].values()))

    def execute(self, sql, params=None, conn=None):
        s, p = _translate(sql, params)

        def run(c):
            with c.cursor() as cur:
                cur.execute(s, p)
                return cur.rowcount if cur.rowcount is not None else -1
        if conn is not None:
            return run(conn)
        with self._connection() as c:
            return run(c)

    @contextlib.contextmanager
    def transaction(self) -> Iterator:
        """Real multi-statement transactions, same as rg/db.py's Lakebase transaction() - the
        connection is opened autocommit=True for everyday single-statement calls (matching how every
        other Engine here behaves), so a transaction block explicitly turns autocommit off for its
        duration and restores it afterwards."""
        with self._connection() as c:
            c.autocommit = False
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                c.autocommit = True

    def ident(self, name: str) -> str:
        parts = name.split(".")
        if len(parts) not in (1, 2, 3) or not all(_IDENT.match(p) for p in parts):
            raise ValueError(f"Invalid Postgres identifier {name!r}")
        return ".".join(f'"{p}"' for p in parts)

    def backup_name(self, table):
        return f"{config.BACKUP_PREFIX}{table}"

    def view_name(self, table):
        return f"{config.MASK_VIEW_PREFIX}{table}"

    def now(self):
        return "now()"

    def date_sub_days(self, expr, days):
        return f"({expr} - (INTERVAL '1 day' * ({days})))"

    def year_trunc(self, expr):
        return f"date_trunc('year', {expr})"

    def rand_expr(self):
        return "random()"

    def concat(self, *parts):
        return f"CONCAT({', '.join(parts)})"

    def substr(self, expr, start, length=None):
        return f"SUBSTR({expr}, {start})" if length is None else f"SUBSTR({expr}, {start}, {length})"

    def instr(self, expr, needle):
        return f"POSITION({needle} IN {expr})"

    def rpad_star(self, expr, n):
        return f"REPEAT('*', LEAST(LENGTH({expr}), {n}))"

    def stars_like(self, expr):
        return f"REPEAT('*', LENGTH({expr}))"

    def right(self, expr, n):
        return f"RIGHT({expr}, {n})"

    def length_of(self, expr):
        return f"LENGTH({expr})"

    def hash_hex(self, expr):
        return f"encode(digest(({expr})::text, 'sha256'), 'hex')"

    def nvl(self, a, b):
        return f"COALESCE({a}, {b})"

    def round_num(self, expr, ndigits):
        return f"ROUND(({expr})::numeric, {ndigits})"

    def to_char(self, expr):
        return f"CAST({expr} AS TEXT)"

    def except_op(self):
        return "EXCEPT"

    def date_literal(self, iso):
        return f"DATE '{iso}'"

    def create_table_as(self, dst, src, conn=None):
        self.drop_table(dst, conn=conn)
        self.execute(f"CREATE TABLE {self.ident(dst)} AS SELECT * FROM {self.ident(src)}", conn=conn)

    def insert_select(self, dst, src, conn=None):
        self.execute(f"INSERT INTO {self.ident(dst)} SELECT * FROM {self.ident(src)}", conn=conn)

    def drop_table(self, name, conn=None):
        self.execute(f"DROP TABLE IF EXISTS {self.ident(name)}", conn=conn)

    def create_or_replace_view(self, name, select_sql, conn=None):
        self.execute(f"CREATE OR REPLACE VIEW {self.ident(name)} AS {select_sql}", conn=conn)

    def drop_view(self, name, conn=None):
        self.execute(f"DROP VIEW IF EXISTS {self.ident(name)}", conn=conn)

    def update_stmt(self, table, alias, sets, where):
        return f"UPDATE {self.ident(table)} AS {alias} SET {sets}" + (f" WHERE {where}" if where else "")

    def delete_stmt(self, table, alias, where):
        return f"DELETE FROM {self.ident(table)} AS {alias} WHERE {where}"

    def ensure_namespace(self, name, conn=None):
        pass   # tables live in the connection's own configured schema (search_path) - nothing to create


def test_connection(host: str, port: int | None, database: str, schema: str, user: str, password: str) -> dict:
    """{"ok": bool, "message": str, "detail": str|None} - same shape connectors.test_connection() expects.
    Never raises; any failure (bad credentials, unreachable host, wrong database/schema) comes back as
    ok=False with a human-readable message."""
    try:
        if not (host and database and schema and user):
            return {"ok": False, "message": "Server hostname, Database, Schema and Username are all "
                                            "required.", "detail": None}
        import psycopg
        conninfo = (f"host={host} port={port or 5432} dbname={database} user={user} password={password} "
                   f"options='-c search_path={schema}' connect_timeout=15")
        with psycopg.connect(conninfo, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                version = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_catalog = %s "
                           "AND table_schema = %s", (database, schema))
                table_count = cur.fetchone()[0]
        return {"ok": True, "message": f"Connected. {table_count} table(s) visible in {database}.{schema}.",
                "detail": version}
    except ImportError:
        return {"ok": False, "message": "The psycopg package isn't installed in this app's environment "
                                        "yet.", "detail": None}
    except Exception as e:  # noqa: BLE001 - network/auth/unreachable-host errors, surfaced as-is
        return {"ok": False, "message": str(e), "detail": None}
