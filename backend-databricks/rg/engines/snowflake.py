"""Snowflake engine for a dynamically-added source (rg/connectors.py's "Add a data source" flow) - a
second, external data-plane option alongside Databricks. Control plane (RG_* tables, Lakebase) is
completely unaffected by this module - see base.py's docstring: an Engine only ever touches SOURCE
tables (the data being governed), never RG_*.

STATUS: built against the Snowflake Python Connector + documented SQL/JavaScript UDF syntax, but not
yet exercised against a live Snowflake account (no test access at the time this was written - see
RETENTIONGUARD_V4_STATUS.md). Treat every dialect primitive below as needing a real first-run
verification pass before this source type is used for anything beyond a connection test and a
METADATA-only discovery.

Field reuse on RG_DATA_SOURCE (mirrors rg/engines/databricks.py's own mapping comment):
    host          -> account identifier (e.g. "xy12345" or "orgname-accountname")
    service_name  -> warehouse
    schema_name   -> schema
    database_name -> database (the one new column this engine needed - see ddl.py's MIGRATIONS;
                     Snowflake's namespace is three-level database.schema.table, one level deeper than
                     Databricks' catalog.schema, so there was nowhere left in the existing columns to
                     put it)
    username      -> the Snowflake login name
    password      -> the Snowflake login password
    port          -> unused (kept only for the generic form's layout, same as Databricks)

Snowflake has its own native column-tagging system (object tagging / SYSTEM$GET_TAG), a close analogue
of Unity Catalog's column_tags that rg/catalog.py's Databricks discovery reconciles against - NOT wired
up here. A Snowflake source's findings will only ever be CLASSIFIER-sourced, never UC_CONFIRMED/
UC_OVERRIDE equivalents, until that reconciliation is written (left as a deliberate follow-up, not an
oversight, to keep this first pass testable in one piece)."""
from __future__ import annotations

import contextlib
import re
import threading
from typing import Iterator

from .. import config
from .base import Engine

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,254}$")
_BIND = re.compile(r":(\w+)")


def _translate(sql: str, params: dict | None) -> tuple[str, dict | None]:
    """':name' -> '%(name)s' - the Snowflake connector's bind style is pyformat, same as psycopg, not
    the ':name' style every rg/* builder (remediation.py, catalog.py, snapshot.py...) writes against.
    Escapes a literal '%' first (e.g. `LIKE 'x%'`) so it survives the connector's own %-substitution -
    same discipline as rg/db.py's _translate() for Lakebase: never pass a '::' cast through this engine."""
    s = sql.replace("%", "%%")
    s = _BIND.sub(lambda m: f"%({m.group(1)})s", s)
    return s, (params or None)


class SnowflakeEngine(Engine):
    name = "SNOWFLAKE"

    def __init__(self, account: str, warehouse: str, database: str, schema: str, user: str, password: str):
        if not (account and database and schema and user):
            raise ValueError("Snowflake source needs Account identifier, Database, Schema and Username "
                             "all filled in.")
        self._account = account
        self._warehouse = warehouse
        self._database = database
        self._schema = schema
        self._user = user
        self._password = password
        self._conn = None
        self._lock = threading.Lock()
        self._pushdown_ready = False

    @property
    def database(self) -> str:
        return self._database

    @property
    def schema(self) -> str:
        return self._schema

    # ---- classifier pushdown: see rg/engines/databricks.py's matching comment and rg/scanner.py's
    # _pushdown_predicate(), which already expects exactly this contract (governance_namespace +
    # rg_is_email / rg_is_luhn_valid / rg_is_luhn_valid_flex, referenced uppercase for any non-Databricks
    # engine - Snowflake's default identifier case-folding is uppercase, so an unquoted CREATE here and
    # an unquoted uppercase reference there resolve to the same object).
    @property
    def governance_namespace(self) -> str:
        return f"{self._database}.RG_GOVERNANCE"

    def ensure_pushdown_udfs(self) -> None:
        if self._pushdown_ready:
            return
        ns = self.governance_namespace
        self.execute(f"CREATE SCHEMA IF NOT EXISTS {ns}")
        self.execute(
            f"CREATE OR REPLACE FUNCTION {ns}.RG_IS_EMAIL(s STRING) RETURNS BOOLEAN AS "
            r"$$ s REGEXP '^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}$' $$")
        # Luhn as a JavaScript UDF rather than a recursive/aggregate SQL expression - Snowflake SQL UDFs
        # have no direct equivalent of Spark's aggregate(transform(sequence(...))) combinator, and a
        # straight imperative loop is both clearer and easier to get right in one unverified pass.
        # Snowflake binds a STRING arg named `s` into the JS scope under its resolved (uppercase) name.
        luhn_js = """
            var digits = (S || '').replace(/[^0-9]/g, '');
            var len = digits.length;
            if (len < {min} || len > {max}) return false;
            var sum = 0, alt = false;
            for (var i = len - 1; i >= 0; i--) {{
                var n = parseInt(digits.charAt(i), 10);
                if (alt) {{ n *= 2; if (n > 9) n -= 9; }}
                sum += n;
                alt = !alt;
            }}
            return sum % 10 === 0;
        """
        self.execute(
            f"CREATE OR REPLACE FUNCTION {ns}.RG_IS_LUHN_VALID(s STRING) RETURNS BOOLEAN "
            f"LANGUAGE JAVASCRIPT AS $$ {luhn_js.format(min=13, max=19)} $$")
        self.execute(
            f"CREATE OR REPLACE FUNCTION {ns}.RG_IS_LUHN_VALID_FLEX(s STRING) RETURNS BOOLEAN "
            f"LANGUAGE JAVASCRIPT AS $$ {luhn_js.format(min=8, max=10**6)} $$")
        self._pushdown_ready = True

    # ---- connection handling: one lazily-opened connection, same shape as DatabricksEngine
    def _open(self):
        import snowflake.connector  # lazy: keeps this optional dependency off the Databricks-only path
        return snowflake.connector.connect(
            account=self._account, user=self._user, password=self._password,
            warehouse=self._warehouse, database=self._database, schema=self._schema,
            client_session_keep_alive=True)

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
        import snowflake.connector
        s, p = _translate(sql, params)

        def run(c):
            cur = c.cursor(snowflake.connector.DictCursor)
            try:
                cur.execute(s, p)
                if cur.description is None:
                    return []
                return [{k.lower(): v for k, v in row.items()} for row in cur.fetchall()]
            finally:
                cur.close()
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
            cur = c.cursor()
            try:
                cur.execute(s, p)
                return cur.rowcount if cur.rowcount is not None else -1
            finally:
                cur.close()
        if conn is not None:
            return run(conn)
        with self._connection() as c:
            return run(c)

    @contextlib.contextmanager
    def transaction(self) -> Iterator:
        """Snowflake supports real multi-statement transactions, unlike Databricks SQL - commit on a
        clean exit, rollback on an exception, same as rg/db.py's Lakebase transaction()."""
        with self._connection() as c:
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise

    def ident(self, name: str) -> str:
        parts = name.split(".")
        if len(parts) not in (1, 2, 3) or not all(_IDENT.match(p) for p in parts):
            raise ValueError(f"Invalid Snowflake identifier {name!r}")
        return ".".join(f'"{p}"' for p in parts)

    def backup_name(self, table):
        return f"{config.BACKUP_PREFIX}{table}"

    def view_name(self, table):
        return f"{config.MASK_VIEW_PREFIX}{table}"

    def now(self):
        return "CURRENT_TIMESTAMP()"

    def date_sub_days(self, expr, days):
        return f"DATEADD(day, -({days}), {expr})"

    def year_trunc(self, expr):
        return f"DATE_TRUNC('YEAR', {expr})"

    def rand_expr(self):
        return "RANDOM()"   # Snowflake has no rand() - confirmed via a real "Unknown function RAND" error

    def concat(self, *parts):
        return f"CONCAT({', '.join(parts)})"

    def substr(self, expr, start, length=None):
        return f"SUBSTR({expr}, {start})" if length is None else f"SUBSTR({expr}, {start}, {length})"

    def instr(self, expr, needle):
        return f"CHARINDEX({needle}, {expr})"

    def rpad_star(self, expr, n):
        return f"REPEAT('*', LEAST(LENGTH({expr}), {n}))"

    def stars_like(self, expr):
        return f"REPEAT('*', LENGTH({expr}))"

    def right(self, expr, n):
        return f"RIGHT({expr}, {n})"

    def length_of(self, expr):
        return f"LENGTH({expr})"

    def hash_hex(self, expr):
        return f"SHA2({expr}, 256)"

    def nvl(self, a, b):
        return f"NVL({a}, {b})"

    def round_num(self, expr, ndigits):
        return f"ROUND({expr}, {ndigits})"

    def to_char(self, expr):
        return f"TO_VARCHAR({expr})"

    def except_op(self):
        return "MINUS"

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
        pass   # tables live in the connection's own database.schema - nothing to create


def test_connection(account: str, warehouse: str, database: str, schema: str, user: str, password: str) -> dict:
    """{"ok": bool, "message": str, "detail": str|None} - same shape connectors.test_connection() expects.
    Never raises; any failure (bad credentials, suspended warehouse, unreachable account) comes back as
    ok=False with a human-readable message."""
    try:
        if not (account and database and schema and user):
            return {"ok": False, "message": "Account identifier, Database, Schema and Username are all "
                                            "required.", "detail": None}
        import snowflake.connector
        conn = snowflake.connector.connect(account=account, user=user, password=password,
                                           warehouse=warehouse, database=database, schema=schema,
                                           login_timeout=15)
        try:
            cur = conn.cursor()
            cur.execute("SELECT CURRENT_VERSION()")
            version = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM information_schema.tables "
                       "WHERE table_catalog = CURRENT_DATABASE() AND table_schema = CURRENT_SCHEMA()")
            table_count = cur.fetchone()[0]
        finally:
            conn.close()
        return {"ok": True, "message": f"Connected. {table_count} table(s) visible in {database}.{schema}.",
                "detail": f"Snowflake {version}"}
    except ImportError:
        return {"ok": False, "message": "The snowflake-connector-python package isn't installed in this "
                                        "app's environment yet - add it to requirements.txt and redeploy.",
                "detail": None}
    except Exception as e:  # noqa: BLE001 - network/auth/warehouse-suspended errors, surfaced as-is
        return {"ok": False, "message": str(e), "detail": None}
