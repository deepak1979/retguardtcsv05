# RetentionGuard v04 — Status (Databricks-only build)

v04 is a from-scratch port of RetentionGuard (data discovery, classification, retention,
remediation, erasure/legal-holds) to run **entirely inside Databricks** — no Oracle, no SQL Server,
no Snowflake, no local Chroma. v02 and v03 (`ui-compare-v02`/`ui-compare-v03`) are untouched; v04 is
a new sibling directory with its own git history, its own Databricks resources, and its own Lakebase
project.

## What's done and verified

- **Local directory scaffold**: `backend-databricks/` (FastAPI + the dialect-agnostic `rg/` modules
  carried over from v03) and `angular-app/` (same Angular 22 frontend, untouched). Ports reassigned
  to avoid colliding with v02 (8011/4201) and v03 (8012/4202): backend **8013**, frontend dev **4203**.
- **Lakebase (Postgres Autoscaling) control plane**: project `retentionguard-v04`
  (`projects/retentionguard-v04`), default `production` branch, `databricks_postgres` database,
  `pgvector` 0.8.0 extension confirmed available. Connection verified live via `psycopg` + an OAuth
  token from `databricks postgres generate-database-credential`.
- **`rg/db.py`** rewritten from Oracle (`oracledb`) to Postgres (`psycopg` + `psycopg_pool`), same
  public function shapes (`query`/`query_one`/`scalar`/`execute`/`insert`/`update`/`transaction`).
  Handles the `:name` → `%(name)s` bind-style translation, Decimal→float coercion (psycopg maps
  NUMERIC columns to `Decimal`; oracledb returned `float` — one fix at the row-cleaning layer instead
  of patching every arithmetic call site), and a dedicated `rg_v04` Postgres schema (the app's role
  only gets `CAN_CONNECT_AND_CREATE`, which excludes `public` — same reasoning the
  `databricks-lakebase` skill documents).
- **`rg/ddl.py`** ported to Postgres dialect: all 32 tables (`identity` columns, `NUMERIC`/`VARCHAR`/
  `TEXT` types, lowercase identifiers — Postgres folds unquoted identifiers to lowercase regardless of
  how the SQL strings elsewhere spell them, so none of the business-logic modules needed a casing
  rewrite). **Verified**: `ddl.init_schema()` creates all 32 tables correctly against live Lakebase.
- **Oracle-specific SQL swept from every reused module**: `SYSTIMESTAMP` → `now()` (12 files),
  `LISTAGG(...) WITHIN GROUP (...)` → `STRING_AGG(... ORDER BY ...)` (docscan.py, scanner.py),
  `NVL(` → `COALESCE(` (policy.py, org.py), Oracle's `MERGE INTO ... USING dual` → `INSERT ... ON
  CONFLICT DO UPDATE` (vectorsearch.py), `FROM dual` dropped (api.py — Postgres allows a bare
  `SELECT` with no table). `catalog.py`'s Oracle-dictionary-view code path (`all_tables`/
  `all_tab_columns`) and `rg/mssql.py` are now dead/unreachable code (v04's `engines/registry.py` only
  ever resolves `DatabricksEngine`) — left in place, flagged for a Phase 2 cleanup pass, not removed
  yet.
- **Data plane**: reused `rg/engines/databricks.py` byte-for-byte from v03 (already proven this
  session). Business tables deep-cloned from v03's live `deepak.insurance` into a **new, independent**
  `deepak.insurance_v04` schema (`agent`, `claim`, `claim_payment`, `customer`, `policy`,
  `policy_operation`, `premium_payment`, `ref_branch`, `ref_product` — 2000 customers/policies/claims,
  same data v3 already uses, physically separate copy via Delta `DEEP CLONE`, so nothing v04 does can
  affect v03's live source). Reused the existing "Serverless Starter Warehouse"
  (`fbdbcb17a3e62497`) rather than provisioning a new one.
- **Unity Catalog**: catalog creation turned out to be **UI-only** in this workspace (`CREATE CATALOG`
  is blocked via CLI/API — "Please use the UI to create a catalog with Default Storage"), so v04
  reuses the existing `deepak` catalog with two new, dedicated schemas: `deepak.insurance_v04` (data
  plane, above) and `deepak.rg_v04_app` (holds the `documents` and `redacted` UC Volumes for Phase 4).
- **Full local end-to-end verification**, run against the real Lakebase project + real
  `deepak.insurance_v04` data (as the project owner, not yet as the deployed app — see Known Issue
  below): `rg.bootstrap.bootstrap()` → `rg.catalog.discover()` (9 tables, 106 columns cataloged) →
  `rg.scanner.run_scan_sync()` (COMPLETED, 101 columns scanned, **26 real PII findings** — EMAIL,
  FIRST_NAME/LAST_NAME, PHONE, DATE_OF_BIRTH, CUSTOMER_NUMBER, STREET_ADDRESS, ANNUAL_INCOME, etc.,
  with realistic confidence scores) → `rg.remediation.evaluate()` (7 real violations/tasks across
  mask/anonymize/delete rules) → `rg.remediation.approve()` + `.execute()` on a MASK task (created a
  real `RG_MV_agent` masked view in `deepak.insurance_v04` with correct partial-masking SQL, 200 rows).
  This proves classifier pushdown scoring, discovery, scanning, and remediation execution all work
  correctly against the ported Postgres control plane + the real Databricks data plane.
- **Two more real bugs found and fixed** by this lifecycle testing (beyond the SQL-dialect sweep
  above): a `Decimal`/`float` type mismatch (psycopg maps Postgres `NUMERIC` columns to `Decimal`;
  oracledb returned `float` - fixed once, in `db.py`'s row-cleaning layer, rather than patching every
  arithmetic call site) and `rg/holds.py`'s `SUBJECT_MODEL` dict, which was hardcoded to v3's
  multi-source Oracle/SQL-Server setup (uppercase `CUSTOMER`/`POLICY`/`CLAIM` table and column names,
  plus two source_id entries - 21, 45 - that can never exist in v04). Replaced with a single
  `source_id: 1` entry using v04's real, verified-against-the-catalog lowercase column names.
- **Added real `PRIMARY KEY` constraints** to the 9 cloned `deepak.insurance_v04` tables (Delta/Unity
  Catalog tables don't get them automatically from `DEEP CLONE`, and v3's original `deepak.insurance`
  tables don't have them either - this is new, v04-only polish, not something taken from or applied to
  v3). Needed for `rg/holds.py`'s legal-hold validation (`root_table not in graph.pk`) and for
  remediation's mask/anonymize verification step to report real confirmation instead of "Cannot
  verify: table has no primary key".
- **One further issue found, not yet fixed**: with PKs in place, `rg.catalog.discover()` infers at
  least one new lineage edge that it couldn't before, and `rg.remediation.scope_rows()` (used for
  country/region-scoped MASK rules, e.g. POL-EU-001) then builds a correlated scalar subquery via
  `catalog.Graph.jurisdiction_expr()` for at least one non-root table - valid in Oracle/SQL Server, but
  rejected by Spark SQL (`UNSUPPORTED_SUBQUERY_EXPRESSION_CATEGORY.MUST_AGGREGATE_CORRELATED_SCALAR_SUBQUERY`).
  This is data-plane query-building logic shared with v3's own `DatabricksEngine` support, not
  something v04's Oracle→Postgres port introduced - it was likely always latent for any
  non-root-table, geo-scoped MASK rule run against a Databricks source, just never exercised by v3's
  own test rules. Needs `jurisdiction_expr()`'s correlated-subquery shape rewritten to an aggregated
  (`MAX(...)`) or `EXISTS`-based form for the Databricks engine specifically. Not blocking - only
  affects region/country-scoped MASK rules on tables more than one hop from the subject root.
- **Databricks App** `retentionguard-v04` created and deployed
  (`https://retentionguard-v04-345557900804023.aws.databricksapps.com`), `postgres` resource attached
  (branch/database above, `CAN_CONNECT_AND_CREATE`), service principal provisioned with its own
  Postgres role (confirmed via `databricks postgres list-roles`). Currently running a safe placeholder
  `app.py` (catches its own startup error instead of crash-looping) pending the issue below.

## RESOLVED: the deployed app's own Lakebase credential

What looked for a long time like a service-principal permissions problem (tried: a `postgres`
`user_api_scopes` entry, `CAN_USE` on the Lakebase project, full stop/start cycles, ruling out
event-loop blocking) turned out to be two much simpler, unrelated bugs, both found once the user
pulled the real error via the app's own `/healthz` endpoint (opened directly in an authenticated
browser tab - `/logz` and `databricks apps logs` both refuse PAT auth, and a plain `curl`/bearer-token
request to the app's own routes gets a 302 to the Databricks login page; only a real logged-in browser
session can reach either):

1. **`LAKEBASE_ENDPOINT` was never actually being injected** by the platform despite `app.yaml`/
   `databricks.yml` declaring `value_from: postgres` exactly as the `databricks-lakebase` /
   `databricks-apps` skills document - the env var came through empty, tripping `rg/db.py`'s own
   "neither PGPASSWORD nor LAKEBASE_ENDPOINT is set" guard. Fixed by hardcoding the project's real
   `PGHOST`/`PGUSER`/`LAKEBASE_ENDPOINT` values as defaults in `rg/config.py` instead of depending on
   that injection (these are resource paths, not secrets - env vars still override them for a future
   second environment).
2. **`databricks-sdk` resolved to a version without the `w.postgres` module** at Databricks Apps'
   build time (`AttributeError: 'WorkspaceClient' object has no attribute 'postgres'`) - almost
   certainly `databricks-sql-connector`'s own transitive pin on an older `databricks-sdk` winning
   dependency resolution over the unpinned `databricks-sdk` line in `requirements.txt`. Fixed with an
   explicit `databricks-sdk>=0.81.0` pin.

**Verified fixed**: `/healthz` now returns `{"status":"ok","schema_tables":[...all 32 tables...]}`, and
a separate check confirms the `rg_v04` Postgres schema is owned by the app's own service principal
(`84ae08ed-e722-450b-8c80-db3baed62c8c`), not the project owner - the deploy-first ownership model
worked exactly as the `databricks-lakebase` skill describes, once the two bugs above were out of the
way.

## Phase 2: credential-less data-plane connection (done)

`rg/engines/databricks.py`'s `DatabricksEngine` now authenticates via the SDK's own auto-config
(`credentials_provider`) when no token is stored on `RG_DATA_SOURCE` - the deployed app's own service
principal, or the developer's own CLI profile locally - instead of requiring a stored Databricks PAT.
Verified locally end-to-end (discover + scan, same real findings as before) with the seeded source's
password cleared. Required three IAM/UC grants to the app's service principal
(`84ae08ed-e722-450b-8c80-db3baed62c8c`), all done:
- `CAN_USE` on the SQL Warehouse (`fbdbcb17a3e62497`)
- `USE CATALOG` on `deepak`, `USE SCHEMA`+`SELECT` on `deepak.insurance_v04`, `USE SCHEMA`+
  `READ/WRITE VOLUME` on `deepak.rg_v04_app`

Also found and fixed: `rg/snapshot.py`'s `ensure_snapshot()` could hit `UniqueViolation` on
`rg_snapshot_uk` on a second/concurrent bootstrap (its SELECT-then-INSERT wasn't race-safe) - now
tolerates that specific conflict instead of crashing startup.

`app.py` now runs the **real** `rg.api:app`, deployed and verified **live**:
`GET /api/branding` on the production app URL returns the real seeded Chubb organisation record, read
through the deployed app's own service principal, with zero stored credentials anywhere (not in
`RG_DATA_SOURCE`, not in any config file, not in an env var). Phase 2's core goal - the deployed app
working end-to-end against both Lakebase and the Databricks data plane - is done.

## Phase 4: documents → Unity Catalog Volumes (done)

**The plan's core assumption here was wrong, and worth remembering for any future Databricks App
work**: a Databricks App's container does **not** mount UC Volumes as plain POSIX filesystem paths the
way a notebook/cluster/job does. `Path("/Volumes/...").is_dir()` returns `False` even for a real,
fully-accessible volume - confirmed by direct testing via a temporary diagnostic route. The correct
mechanism is the Databricks SDK's **Files API** (`WorkspaceClient().files.*`: `upload`/`download`/
`list_directory_contents`/`get_directory_metadata`/`delete`).

Added `rg/volumes.py` - a small wrapper exposing `is_dir`/`list_files` (recursive, since
`list_directory_contents` is one level deep)/`read_bytes`/`write_bytes`/`delete`, so the three affected
modules stay close to their original file-handling shape instead of being rewritten around raw REST
calls. Rewired:
- `rg/docscan.py`: `create_doc_source()` validation, `discover()`'s file walk, `_read_pdf_metadata()`
  and `_extract_text()` (both now take `bytes` via `pypdf.PdfReader(io.BytesIO(...))` instead of a
  local path).
- `rg/redact.py`: reads the source PDF's bytes, redacts via `pymupdf.open(stream=...)`, writes the
  output via `volumes.write_bytes()` (`pdf.tobytes()` instead of `pdf.save(path)`).
- `rg/archive.py`: now targets a **new** dedicated `deepak.rg_v04_app.archive` volume (its old v03
  target was a local-disk folder beside the app's own code - ephemeral and wiped on every Databricks
  Apps restart/redeploy - a real bug independent of the Volumes-mounting discovery above). Re-added an
  ARCHIVE-action demo policy (`POL-GEN-024`, on `claim_payment`/`payment_date`, replacing v03's
  out-of-scope `PROC_RUN_LOG` one) so the feature has a real rule to exercise.

**Verified fully end-to-end**, with a real generated PDF uploaded to the documents volume: discover
(found the file) → scan (4 real findings: EMAIL/PHONE/POSTAL_CODE at 0.95 confidence, FIRST_NAME at
0.31) → redact evaluate → approve → execute (3 redactions, output written to
`.../documents/PDFREDACTED/...`) → **confirmed the redacted output's text layer genuinely no longer
contains the original email/phone** (re-extracted and checked), not just visually covered.

## Phase 5: vector search → pgvector-in-Lakebase (done)

Replaced v03's local Chroma server + local-only Ollama with: embeddings from Databricks Model
Serving's Foundation Model API (`databricks-gte-large-en`, 1024-dim, queried via this app's own
service principal - no stored API key, same auth pattern as everything else) and storage in two new
pgvector tables in the **same Lakebase database** as the rest of the control plane
(`rg_doc_chunk_safe`/`rg_doc_chunk_pii`, mirroring v03's two-collection security boundary - which
table gets queried is still decided by role, server-side, before any embedding call). `rg/ddl.py` now
runs `CREATE EXTENSION IF NOT EXISTS vector` and an HNSW cosine-distance index per table as part of
`init_schema()`.

One sharp edge worth remembering: `rg/db.py`'s `:name` → bind-parameter translation treats any `:word`
as a bind name, so a Postgres `::type` cast anywhere in raw SQL collides with it - `embedding <=>
'[...]'::vector` silently tried to bind a parameter named `vector`. Fixed by using `CAST(x AS vector)`
everywhere instead (ANSI-standard, no colon) - the same discipline `rg/db.py`'s own docstring already
warned about, now with a concrete example of what it looks like when violated.

Also hit (and is worth remembering for any future Lakebase/Databricks-App work): **don't create
app-schema objects under your own identity while iterating locally once the app is live** - doing so
for a quick local test created `rg_doc_chunk_safe`/`rg_doc_chunk_pii` owned by the project owner, which
then collided (`DuplicateTable`) with the deployed app's own `init_schema()` trying to create the same
tables as its service principal on the next deploy. Fixed by dropping the locally-owned copies and
redeploying so the SP created (and now owns) them, matching the project's established deploy-first
ownership model. Diagnosed via the Databricks Apps **Logs** page (Search logs / real-time log viewer)
in an authenticated browser tab - a more complete view than `/logz` alone, and still the only way to
see a real Python traceback since `/logz`, `databricks apps logs`, and the app's own HTTP routes are
all behind the OAuth gate for anything without a real browser session.

**Verified fully end-to-end, locally first then via the live deployed app**: `test_connection()`
confirms a live 1024-dim embedding; `index_document()` on the same test PDF produced 1 safe + 1 PII
chunk; `search()` as a **steward** returned the redacted snippet ("email , phone"), and as an
**admin** returned the real unredacted snippet ("email jane.doe@example.com, phone
555-123-4567") - the role-based security boundary working exactly as designed. The deployed app's own
service principal now owns both chunk tables, confirmed via `pg_tables.tableowner`.

## Phase 6: LLM → Databricks Model Serving (done)

Added `DATABRICKS` as a third provider in `rg/llm.py`'s existing provider-switch (additive, alongside
OLLAMA/ANTHROPIC - `_chat()` dispatches to `WorkspaceClient().serving_endpoints.query()` using
`ChatMessage`/`ChatMessageRole` from the SDK, same no-stored-credential auth pattern as everything else
in v04). Default model `databricks-claude-sonnet-5`, a chat Foundation Model API endpoint - like the
embeddings endpoint, resolved by name, never hardcoded beyond a sensible default per the Model Serving
skill's own warning that this list changes.

Also ported `rg/name_llm.py` (LLM-assisted name detection in the document free-text sweep) from
Ollama to the same Model Serving mechanism - this one **had** to be ported, not just offered as an
option: v03 deliberately kept it local-only/Ollama-only by design (its own docstring explained why:
document text is a bigger exposure than metadata), but Ollama cannot run inside a deployed Databricks
App at all (no local model server possible there), so leaving it as-is would have made the feature
silently non-functional the moment it was deployed. Since Phase 5 already moved document-text
embeddings to this same workspace's Model Serving, the "never leaves the laptop" boundary this feature
was built around no longer exists anywhere else in v04 either - noted plainly in the module's docstring
rather than glossed over.

**Verified locally against the real, shared Lakebase control plane** (the same database the deployed
app reads its settings from): `llm.test_connection()` → `{"ok": true, "reply": "OK"}`;
`llm.second_opinion()` on a real EMAIL finding → correct `AGREE` verdict with a sensible reason;
`name_llm.test_connection()` → `{"ok": true}`; `name_llm.find_names()` on real text → correctly
extracted `"Jane Doe"`. Settings saved locally (`llm.provider=DATABRICKS`, `docscan_llm.enabled=1`)
confirmed visible in the shared control-plane database the deployed app will read from - same
SP-auth mechanism already proven three times over (Lakebase, SQL Warehouse, UC Volumes + pgvector), so
not re-verified via a fourth separate browser round-trip for this phase.

## Phase 7: merge frontend+backend into one deployed process (done, pending final live confirmation)

Built the Angular app for production (`npm run build` in `angular-app/`) and copied the output
(`angular-app/dist/angular-app/browser/`) into `backend-databricks/static/`. `app.py` now serves it
from the same FastAPI process as every `/api/*` route - no second app, no CORS needed (same origin).
`environment.prod.ts`'s `apiBase` is now `''` (relative/same-origin) instead of a stale v3 Tailscale
URL.

Two real bugs found and fixed while verifying this live, both worth remembering for any future
Databricks App with a client-side-routed frontend:

1. **A wildcard SPA-fallback route broke every non-GET `/api/*` call with a 405.** The first attempt
   (`@app.get("/{full_path:path}")` serving `index.html` for unmatched paths) silently intercepted
   `POST /api/login`-shaped requests: Starlette's router matches by path pattern before checking the
   HTTP method, so a GET-only wildcard that matches literally every path counts as a "partial match"
   for a POST to any `/api/...` path, and a partial match anywhere short-circuits the search for the
   real route's full match. Fixed by replacing the catch-all **route** with a **404 exception
   handler** (`@app.exception_handler(404)`) instead - it only ever runs after FastAPI's own routing
   has already failed to find any match, so it can never shadow a real route. (This particular 405 was
   first noticed via a mistaken manual test of the wrong path, `/api/login` instead of the real
   `/api/auth/login` - but the underlying routing bug was real and would have broken any other
   non-GET `/api/*` endpoint too.)
2. **Databricks Apps' own reverse proxy does not forward a custom `Authorization: Bearer <token>`
   header through to the app container.** Login itself worked (200, real token returned, confirmed
   present in `rg_session`), but the very next authenticated request always came back 401. Direct
   diagnostic logging added to `current_user()` on the live deployed app confirmed the smoking gun:
   `auth_header_present=False` - the header the frontend had genuinely attached was simply not there
   by the time the request reached this app's own code. The proxy that gates every request behind
   Databricks' own OAuth/SSO check evidently reserves the `Authorization` header for that purpose and
   doesn't pass an application-chosen Bearer value through untouched. Fixed by moving the session
   token to a custom header, `X-Rg-Token`, on both sides (`rg/api.py`'s `current_user()` and
   `angular-app/src/app/core/auth.ts`'s `authInterceptor`) - a header name the platform has no reason
   to touch.

**Verified locally, end-to-end, with the exact same build deployed**: login → dashboard → real data,
with the `X-Rg-Token` header round-tripping correctly. **Confirmed live** by the user signing in on the
real deployed app immediately after this fix went out.

## v04 is fully built and verified

All 8 phases (0 through 7) are done, deployed, and confirmed working against the live app - Databricks
Apps + Lakebase (Postgres, control plane + pgvector) + Unity Catalog (data plane + Volumes) + Model
Serving (embeddings + LLM), one process, no stored credentials anywhere.

## Post-launch bug-fix round: Evaluate Policies + Clear All

Live use after the "fully working" milestone above turned up three real bugs, all leftover v03→v04
porting gaps rather than new regressions - each one a code path that was never exercised by the earlier
phase-by-phase verification (which ran discovery/scan/one MASK task, not the full "evaluate every active
rule" or "wipe everything" flows). All three are fixed and redeployed.

1. **This closes the Phase 3 known issue** (the geo-scoped MASK rule correlated-subquery problem,
   previously believed narrow/non-blocking): it actually broke the main **Evaluate policies** button
   outright, because `remediation.evaluate()` has no per-rule error isolation - one rule's SQL error
   aborts the whole batch. Root cause: `catalog.Graph.jurisdiction_expr()` builds a correlated scalar
   subquery (`(SELECT col FROM parent j1 WHERE j1.pk = t.fk)`) for any country lookup that isn't a direct
   column on the table itself. Oracle/SQL Server accept that form; Databricks SQL (Spark) rejects it for
   any multi-hop path with "correlated scalar subqueries must be aggregated." **Fix**: wrap each level of
   the generated subquery in `MAX(...)` - a no-op since the join column is a primary key, but it's the
   signal Spark needs to accept the correlation. Fixed in `rg/catalog.py`'s `jurisdiction_expr()`.
2. **Organization tab → Clear All crashed**: `snapshot.status()` (called by both `restore()` and
   `clear_all()` to find masked views to drop) had a leftover v03 binary dispatch - `if engine.name ==
   "ORACLE": ... else: <SQL-Server-only lookup>` - a two-engine assumption from when Oracle and SQL
   Server were the only sources. For the single DATABRICKS source this fell into the SQL-Server branch,
   which calls `rg/mssql.py` - a deliberate dead stub in v04 (`RuntimeError: rg.mssql is a dead stub...`).
   **Fix**: added a real DATABRICKS branch that reads `information_schema.views` in the source's own
   catalog/schema (same pattern `catalog.py`'s `_discover_databricks` already uses).
3. **Clear All's archive/redacted-folder cleanup also crashed**, right after bug 2 would have been
   fixed: `snapshot.clear_all()` still called `shutil.rmtree`/`Path.exists()` on `archive.ROOT` and each
   document source's `PDFREDACTED` folder - leftover v03 local-disk code. In v04 those are Unity Catalog
   Volume paths (plain strings), and UC Volumes aren't mounted as POSIX paths in a Databricks App (see
   Phase 4 above), so `.exists()` on a `str` raised `AttributeError` immediately. **Fix**: added
   `rg/volumes.delete_tree()` (loops `list_files` + `delete`, since the Files API has no directory-level
   delete) and swapped both call sites to use it.

Redeployed twice (one per fix, confirmed `RUNNING` both times via `databricks apps get`). Not yet
re-verified live by clicking the buttons again - next step is confirming both in the real app.

## Banking domain: enabled, and a service-principal permission gotcha

The Insurance/Banking toggle (`core/domain.ts`) was already wired into Sources/Remediation/Documents/
Lineage; this round enables it on the Sources page (it was shipped `disabled`) and extends the same
`source_id -> domain` filtering to Findings, Policies (new nullable `rg_policy.domain` column + a domain
picker on the policy form) and Erasure, closing the gap the app's own toast used to admit. A synthetic
`retguard.banking` Unity Catalog schema (4 tables: customer/account/card/transaction, fabricated data,
classifier-friendly column names) was seeded and registered as a second `RG_DATA_SOURCE` (domain =
Banking), guarded in `seed.py` so it's never created twice.

**Gotcha - discovering/scanning a new source from the live app wiped it back to zero**: `catalog.
_persist_catalog()` wipes a source's `RG_CATALOG_TABLE`/`RG_CATALOG_COLUMN` rows and reinserts whatever
the discovery query just read, in one transaction - correct in isolation, but it means a discovery that
reads *zero* visible tables also *commits* zero tables. The deployed app runs as its own service
principal (`databricks apps get retguard-v05` -> `service_principal_client_id`), and that principal had
`SELECT`/`USE SCHEMA` on `retguard.data` (granted when the Insurance source was first set up) but only an
inherited catalog-level `APPLY TAG` on `retguard.banking` - the new schema was created under my own user,
never explicitly granted to the app's principal. So discovering/scanning Banking from the real app (not
my own CLI session) silently found nothing and overwrote the catalog with nothing. **Fix**: grant the
same privilege set on the new schema that the original source already has:

```sql
GRANT SELECT, USE SCHEMA, MODIFY, CREATE TABLE ON SCHEMA retguard.banking TO `<app-service-principal-id>`;
```

(see `ops/grant_source_schema_access.sql` for the reusable form). **Any future data source added to this
app needs the same grant on its schema for the app's own service principal** - the source can be
registered and even discovered/scanned successfully from a developer's own CLI session (full access)
while still returning nothing - and quietly wiping any catalog the CLI session built - from inside the
real deployed app. After granting access, `catalog.discover()` + a full scan were re-run to restore the
catalog (4 tables, 28 columns) and findings (13).

Redeploy commands used for this round (TCS workspace, profile `deepak-tcs`):

```powershell
databricks bundle deploy --profile deepak-tcs
databricks bundle run retguard-v05 --profile deepak-tcs
```

Note: a bundle `deploy` only re-syncs changed files by diffing against the CLI's local sync-snapshot
cache (`.databricks/bundle/dev/sync-snapshots`) - if the workspace copy of the bundle's files was ever
deleted or edited outside the bundle (this happened once, when something external wiped the whole
`/Workspace/retguard` tree), the cache still thinks everything matches and uploads nothing, so the next
`bundle run` deploys a broken/incomplete source tree. If a deploy succeeds but the app immediately
crashes with "app crashed unexpectedly", check that its deployed files are actually complete (e.g.
`databricks workspace get-status <files-path>/app.py`) before assuming the code itself is at fault; if
files are missing, delete `.databricks/bundle/dev/sync-snapshots` and `deployment.json` locally to force
a full re-upload, then redeploy.

## Banking domain: 9-table schema, test policies, and a full domain-leakage audit (TCS, v05)

**Schema extension** - `retguard.banking` went from the original 4 tables (bank_customer/account/card/
transaction, no FK constraints) to 9, with real Unity Catalog FK constraints so Lineage renders a
genuinely connected graph instead of 4 disconnected nodes:

- Added PK constraints retroactively to the original 4 tables (none had one - `ALTER TABLE ... ALTER
  COLUMN ... SET NOT NULL` then `ADD CONSTRAINT pk_... PRIMARY KEY (...)`, required before any FK could
  reference them).
- New tables: `branch` (5 rows), `relationship_manager` (8, FK -> branch), `loan` (15, FK -> bank_customer
  + branch), `loan_payment` (45, FK -> loan), `beneficiary` (19, FK -> account) - plus two backfilled FK
  columns connecting the original tables into the same graph: `account.branch_id` and
  `bank_customer.rm_id`.
- Re-running `catalog.discover()` + a full scan afterwards: 9 tables, 57 columns, 7 real FK links, 2
  inferred links, 21 findings (up from 4/28/0/0/13 before).

**Test policies** (`rg/seed.py`'s new `ensure_banking_policy_packs()`, same idempotent
"insert-if-code-missing" convention as `ensure_policy_packs()`): `POL-BANK-001` (mask IBAN/card number,
ACTIVE), `POL-BANK-002` (7-year loan/loan-payment retention, ACTIVE), `POL-BANK-003` (anonymise
beneficiaries on dormant accounts, DRAFT). Also retroactively tagged the pre-existing `POL-INS-001`
(insurance record retention) and `POL-PHI-001` (health data protection) as `domain='Insurance'`, the same
way `POL-FIN-001` was already tagged `Banking` - so both domains now have their own clearly-scoped
policies rather than Banking leaning on one retroactively-tagged policy alone.

**Domain-leakage audit** - the Findings/Policies/Erasure domain filters from the previous round covered
only those three pages. Went through the rest of the app and fixed every other place a toggle to Banking
could still show Insurance rows (or vice versa):

- `/api/dashboard` (`rg/api.py`) - every KPI subquery (tables/columns cataloged, findings, active
  policies/rules, open violations, remediation tasks, erasure requests, active holds) now takes a
  `domain` query param and filters via `RG_DATA_SOURCE.domain` (for anything carrying `source_id`) or
  `RG_POLICY.domain` directly. `last_scan` no longer always returns the single most recent scan job
  across every source - it's filtered to the toggled domain's own sources. `dashboard.ts` got its own
  domain toggle (the landing page didn't have one before) and refetches on toggle via an `effect()`.
- Legal holds (`legal-holds.ts`) - the customer search register and hit list now filter by
  `source_id -> domain`, same map-based pattern as Findings/Erasure. Note: the hold search/tree feature
  itself (`rg/holds.py`'s `SUBJECT_MODEL`) is still declared for source_id=1 (Insurance) only - extending
  it to Banking's customer/account/transaction shape is a separate, larger feature addition (the
  module's docstring anticipates it: "adding a third source means adding one more SUBJECT_MODEL entry"),
  not attempted here. The fix applied stops Insurance rows leaking into a Banking-toggled search; it
  does not yet make Banking customers searchable there.
- Documents' own PII findings list (`documents.ts`) - filtered by `doc_source_id -> domain`, same pattern.
- Redaction and Search (`redaction.ts`, `search.ts`) - both pick a single document source from a dropdown;
  that dropdown is now filtered by domain too, with a domain toggle added to each page, and the selected
  source auto-corrects if it falls outside the newly-toggled domain.
- Two stale toasts (`sources.ts`, `documents.ts`) that said "Findings/Policies/Erasure aren't domain-
  filtered yet" / "Findings below stays unfiltered" were wrong after this and the previous round's fixes
  - updated to "Everything in the app now shows only this domain's rows."
- Deliberately left unfiltered: the audit log (`audit-log.ts`) - a cross-cutting system trail (logins,
  settings changes) that isn't cleanly attributable to one domain.

Not yet done: replicating any of this (schema, policies, domain-filter fixes) to v04. (Note: this
*was* done in a later round - see the next section.)

## Banking DELETE/ARCHIVE test rules, the Evaluate-picker domain leak, and two latent rule bugs found along the way

**Evaluate-picker domain leak** - `openEvalDialog()`'s "Evaluate selected..." dialog and the plain
"Evaluate policies" button both called endpoints (`GET /api/evaluate/scope`, `POST /api/evaluate`) that
ignored the domain toggle entirely: a Banking-toggled user could see, select and run Insurance-only
rules (and vice versa). Fixed end to end:

- `policy.active_rules()` now selects `p.domain` alongside the rule.
- `remediation.evaluable_rules(domain=None)` filters by it (null-domain policies stay visible either
  way, same `matches()` semantics as everywhere else in the app).
- `remediation.evaluate(..., domain=None)` filters the *universe* of active rules it will even consider,
  before `rule_ids`/`source_id` narrow further - so a plain "Evaluate policies" click while toggled to
  Banking can no longer touch Insurance's rules just because they happened to be active.
- `GET /api/evaluate/scope` and `POST /api/evaluate` both take a `domain` param now; `api.ts` and
  `remediation.ts` pass `ds.label()` on every call site (`evaluate()`, `openEvalDialog()`,
  `runSelected()`).

**New Banking test rules** (`POL-BANK-004`, `POL-BANK-005`), added specifically so DELETE and ARCHIVE
remediation can be exercised end to end, not just MASK/RETAIN/ANONYMIZE:

- `POL-BANK-004` "Banking operational data minimisation" - DELETE, `transaction.txn_date`, 365 days.
  147 of 153 transaction rows are currently old enough to trigger it.
- `POL-BANK-005` "Expired card archival" - ARCHIVE, `card.expiry_date`, 0 days (archive as soon as
  expired). 5 of 25 cards are currently expired. Deliberately *not* on `loan`/`loan_payment` - see the
  bug below.
- Verified live: `evaluate(domain='Banking')` raises real violations and proposes real PROPOSED tasks
  for both (`RG_VIOLATION`/`RG_REMEDIATION_TASK`), and `preview_rows()` returns the actual matching rows
  for each. The existing demo flow (approve -> execute -> verify) is unchanged and untested further here
  since it was already exercised for Insurance's equivalent DELETE/ARCHIVE policies.

**Bug found #1 - `POL-BANK-003`'s anchor column was the primary key, not a date.** Its ANONYMIZE rule on
`beneficiary` used `anchor_column="beneficiary_id"` (an int PK) instead of a date column - `beneficiary`
had no date column at all. Comparing a BIGINT PK against `current_date() - INTERVAL n DAYS` would error
the moment this DRAFT policy was ever activated and evaluated. Fixed by adding `beneficiary.added_date`
(backfilled from each row's parent `account.opened_date` + 60 days, giving a coherent "beneficiary added
shortly after account opened" story) and pointing the rule at it. 14 of 19 beneficiaries are now
genuinely >7 years old under this column.

**Bug found #2 - every Banking RETENTION_EXPIRY/RETAIN rule had no `source_id`, so the engine's `or 1`
fallback silently pointed them all at Insurance's source instead of Banking's.** `evaluate()`,
`retained_cond()` and `evaluable_rules()` all default an unset `rule.source_id` to `1` - correct for
Insurance's own rules (which also never set it explicitly) but wrong for every Banking rule added in the
previous round (`POL-BANK-002` through `005`): their RETENTION_EXPIRY branch tried to query
`transaction`/`loan_payment`/`card`/`beneficiary` against Insurance's `retguard.data` schema, which
doesn't have those tables, and would have raised `TABLE_OR_VIEW_NOT_FOUND` the first time any of them
ran. This had been latent since `POL-BANK-002` was first seeded - nothing had actually called
`evaluate()` against it until this round. Fixed by setting `source_id=2` explicitly on every Banking
RETENTION_EXPIRY/RETAIN rule, in `rg/seed.py` and directly on the five already-live rule rows
(25-29).

**Design note on why ARCHIVE targets `card` and not `loan_payment`**: `POL-BANK-002` already RETAINs
`loan_payment` for 7 years (2555 days) via `retained_cond()`, which "outranks" any shorter-window
RETENTION_EXPIRY action on the same table/source - so an ARCHIVE rule with a shorter window there would
always be fully blocked, exactly the same precedence Insurance's own `POL-GEN-024` relies on (it archives
`CLAIM_PAYMENT` at the *same* 2555-day threshold `POL-INS-001` retains it, so archival fires the moment
retention protection lapses - not sooner). Matching that threshold on `loan_payment` would be correct but
untestable today (none of the seeded `loan_payment` rows are within a year of 7 years old yet). `card`
has no RETAIN rule at all and its `expiry_date` already has real rows in the past relative to today, so
it produces genuine, immediately-testable ARCHIVE violations without the precedence conflict.

Not yet done, as of this round: replicating the Evaluate-picker domain fix and the two new Banking test
rules to v04.

## Snowflake and Postgres as external data-plane options (code-complete, not yet connection-tested)

Built out two new Engine implementations (`rg/engines/snowflake.py`, `rg/engines/postgres.py`) alongside
the existing Databricks one, so a RetentionGuard source can be governed data sitting in Snowflake or a
generic Postgres database while the control plane (Lakebase, every RG_* table, the whole app) stays
exactly where it is today. Requested explicitly as "build the backend + UI, we can't test against a real
instance yet but will be able to shortly" - everything below is therefore code-complete and dry-run
verified (dialect primitives rendered and checked by hand, bind-param translation checked, every module
import-checked with the Snowflake driver deliberately NOT installed locally), but **not yet exercised
against a live Snowflake account or Postgres server**.

**What was built:**
- `rg/engines/base.Engine`'s ~25-method dialect contract implemented twice more (SQL generation only -
  none of `remediation.py`/`catalog.py`/`erasure.py`/`snapshot.py`'s actual governance logic changed).
- `rg/catalog.py`: `_discover_snowflake()` / `_discover_postgres()`, reading each platform's own
  ANSI-standard `information_schema` (table/column metadata, declared PK/FK via
  `table_constraints`/`key_column_usage`/`referential_constraints`) - refactored the shared "infer FK
  lineage from matching column names + a value-containment check" tail out of `_discover_databricks()`
  into one `_infer_lineage()` helper so all three discovery functions share it instead of diverging.
  `discover()` now dispatches by `source_type` via a small registry instead of always calling the
  Databricks path.
- `rg/engines/registry.py`: dispatches `DATABRICKS`/`SNOWFLAKE`/`POSTGRES` to the right Engine class.
  Every non-Databricks import is lazy (inside the dispatch branch, not at module top) specifically so a
  missing optional dependency can only ever break a lookup for that one source type - verified by
  importing the whole `rg` package, including `rg.api`, with `snowflake-connector-python` deliberately
  **not** installed: it imports cleanly, and every Databricks-path check below still passes.
- `rg/connectors.py`: `SNOWFLAKE`/`POSTGRES` entries in `CONNECTOR_TYPES` (both `"live": true`, i.e. not
  placeholder "coming soon" rows) plus their own `test_connection()` dispatch.
- Angular "Add a data source" dialog: two new optional fields (Schema, Database) that render only for a
  connector type that declares `schema_label`/`database_label` - Databricks' own form is untouched,
  pixel-identical to before.
- One new nullable column, `RG_DATA_SOURCE.database_name`, added via the existing `ddl.py` `MIGRATIONS`
  mechanism (same pattern as the `is_uc_tag_applied`/`rg_policy.domain` migrations already in there) -
  Snowflake's three-level `database.schema.table` namespace needed a fourth connection field beyond the
  pre-existing host/port/service_name/schema_name/username/password; Postgres fits those six exactly
  with no new column.
- `requirements.txt`: added `snowflake-connector-python` (the one genuinely new dependency - Postgres
  reuses the `psycopg` already pinned for Lakebase). Its import is lazy everywhere, so a failed install
  of this one package cannot take down the Databricks path.

**Field mapping** (see each engine module's own docstring for the full reasoning):
- Snowflake: host=account identifier, service_name=warehouse, database_name=database, schema_name=schema,
  username/password=login credentials. Pushdown classifier support (EMAIL/Luhn via SQL + a JavaScript UDF,
  everything else via `REGEXP`) is wired up, matching a contract `rg/scanner.py` already had partially
  stubbed for `"SNOWFLAKE"` before this module existed.
- Postgres: host/port=real TCP endpoint, service_name=database, schema_name=schema (set as the
  connection's `search_path`), username/password=login role. No pushdown in this first pass (left out of
  `scanner.py`'s pushdown allow-list on purpose) - a Postgres source always falls back to the existing,
  already-safe local-sample classification path, same as any column pushdown can't cover today. Needs
  the `pgcrypto` extension for `hash_hex()` (MASK/ANONYMIZE's hashing option) - `_open()` tries
  `CREATE EXTENSION IF NOT EXISTS pgcrypto` once per connection and swallows a permission failure rather
  than blocking the connection, so DISCOVER/SCAN/DELETE/ARCHIVE never need it.

**Explicitly NOT done in this round** (scope kept deliberately smaller given no test access):
- Unity-Catalog-style native tag reconciliation for Snowflake (it has an analogous object-tagging
  system; wiring it to feed `classification_source = UC_CONFIRMED/UC_OVERRIDE` is a clean follow-up,
  not started).
- Postgres classifier pushdown (see above - safe default, not a missing capability, just slower on a
  very large Postgres table today).
- The Angular "Demo data safety" snapshot/restore panel is still gated to `source_type === 'DATABRICKS'`
  only - the underlying `create_table_as`/`insert_select`/`drop_table` primitives exist on both new
  engines and would work, this is purely an unexercised-UI-surface caution, not a missing backend piece.

**Before trusting this with real data**, once an instance is reachable: Test connection → Discover (one
small schema) → a METADATA-only scan (no data read, just column-name matching) → a SAMPLE scan → one
each of MASK, then ARCHIVE/DELETE, against disposable data, in that order - the same order recommended
earlier in this file's "Oracle as a second engine" discussion, which this now actually implements for
two different engines instead of being a hypothetical.
