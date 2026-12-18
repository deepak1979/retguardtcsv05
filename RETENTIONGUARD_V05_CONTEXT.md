# RetentionGuard v05 (TCS Databricks) — Context for Cross-Project Analysis / Fitment

*Prepared for sharing into another project as background context — e.g. an RFP/fitment or architecture-compatibility review. Reflects the `ui-compare-v05` build as of December 2026, deployed on the TCS Azure Databricks workspace.*

## 1. What it is

RetentionGuard is a **data governance product**: it discovers sensitive data across an organisation's systems, classifies it, and enforces policy-driven protection (masking/anonymisation), retention and erasure — with full audit evidence for every action.

v05 is a **port of the v04 build onto a different Databricks workspace** (TCS's Azure workspace, PAT-based auth, profile `deepak-tcs`) rather than a redesign — the product behaviour, data model and UI are the same lineage as v04; what differs is deployment target, some config names, and a round of domain/multi-org hardening done after the port.

## 2. Core capabilities

- **Discovery & cataloging** — reads a data source's own metadata (tables, columns, types, primary/foreign keys, inferred lineage) into an internal catalog.
- **Classification** — pattern, dictionary and name-based PII/PHI detection with confidence scoring, pushed down as SQL on Databricks rather than pulling raw values back to the app.
- **Policy engine** — policies and rules scoped **Global / Region / Country**, with an override hierarchy. Actions: `MASK` (partial/hash/tokenize/full, view-based or destructive in-place), `ANONYMIZE`, `ARCHIVE` (export-then-delete, recoverable), and retention-driven `DELETE`.
- **Domain scoping (Insurance / Banking)** — every policy and rule belongs to a domain; a UI toggle switches the active domain (persisted client-side). As of this build, **both** the "Evaluate selected policies" picker and the plain "Evaluate policies" action are correctly domain-scoped end-to-end (backend `evaluate()`/`evaluable_rules()` filter by domain before anything else runs) — fixed in this build after being found to leak across domains.
- **Remediation lifecycle** — evaluate policies against findings → violations raised → remediation tasks proposed with a dry-run SQL plan → human approval (admin) → execution → automatic post-execution verification. Destructive actions are preceded by an automatic table-level snapshot.
- **Legal holds** — exempt specific rows from retention/erasure; respected everywhere a retention/erasure action would otherwise touch that data. A `RETAIN` rule on a table always outranks a shorter-window `ARCHIVE`/`DELETE` rule on the same table/source.
- **Erasure / subject-rights requests** — DSAR-style erasure that walks the FK/lineage graph across related tables, and purges the subject's footprint from document governance (source/redacted PDFs in UC Volumes) and both pgvector semantic-search indexes (safe + PII).
- **Document governance** — discovers PDF documents, scans metadata and free-text body for PII, performs genuine text-layer redaction (content removed, not painted over), with tracked redaction-batch history.
- **Semantic search** — natural-language search over classified documents via vector embeddings, role-gated (non-privileged roles never see PII-bearing results).
- **LLM "second opinion"** — on-demand LLM review of a classifier's finding.
- **Multi-domain support** — independent Insurance and Banking domains, each with their own data sources, catalogs, findings and now (this build) verified-correct, genuinely testable DELETE/ARCHIVE example rules with real matching rows.
- **Multi-tenant branding** — multiple "organizations" configurable (logo, banner colour, accent colour) and switchable live with no redeploy — currently seeded with Chubb, CIBC, Zurich, Allianz, ERGO, Munich Re, ABN AMRO and Trygg; one is marked active at a time and the app's own in-process cache (2-second TTL) picks up a change without a restart.
- **Role-based access** — `admin` / `steward` / `viewer` roles control who can edit policies, approve/execute remediation, or only view.
- **Full audit trail** — every create/update/delete/login/execute/evaluate action logged with who, what, when.

## 3. UI map (Angular SPA tabs)

`Dashboard · Sources · Documents · Findings · Lineage · Policies (list/detail) · Remediation · Redaction · Erasure · Legal Holds · Organisation · Audit Log` — plus Login. Semantic search is reached from the dashboard rather than as a standalone route in this build.

## 4. Architecture & tech stack

| Layer | Technology |
|---|---|
| Frontend | Angular SPA, built to `dist/angular-app/browser/*` and served as static files by the backend |
| Backend | FastAPI (Python), single process serves both the UI (static build) and the REST API |
| Control plane (app state) | **Lakebase** — Databricks managed Postgres. Project `rglkbase`, branch `production`, database `databricks-postgres`, app schema `rg_tcs`. Holds users, sessions, policies, findings, violations, remediation tasks, audit log, organizations, and pgvector embeddings for semantic search |
| Data plane (governed business data) | **Unity Catalog + Delta**, catalog `retguard` — schema `data` (Insurance), schema `banking` (Banking), app-support schema `app` (documents/redacted/archive volumes) |
| Documents | Unity Catalog Volumes under `/Volumes/retguard/app/{documents,redacted,archive}`, via the Databricks SDK Files API |
| Vector search | `pgvector` extension inside the same Lakebase Postgres database |
| LLM / embeddings | Databricks Model Serving (Foundation Model APIs) |
| Deployment | One Databricks App (`retguard-v05`), deployed via a Databricks Asset Bundle (`databricks.yml`, bundle name `retguard-v05`), platform-managed compute, auto-provisioned service principal |
| Auth into the app's data | App's own service-principal identity (OAuth, credential-less) for Unity Catalog/Lakebase/Model Serving — never the signed-in viewer's own Databricks permissions |

### Why this matters for compatibility analysis
- No external dependencies: no Oracle/SQL Server/Snowflake, no external vector database, no external LLM API key required.
- Single deployable unit: one Databricks App, one URL, one process.
- Fully Delta/Unity-Catalog-native on the data-plane side — sits directly on data already governed by a Databricks lakehouse, no ingestion/ETL step to bring data "into" the tool.
- Nothing is hard-coded to a workspace: catalog, schema, SQL Warehouse, Lakebase project/branch/database and Volume paths are all config/env values — this v05 build is itself proof of that, being the same application ported from one Databricks account (v04, AWS) to a completely different one (TCS, Azure) by changing configuration, not code.

## 5. Security & access model

Two independent layers, no credential sharing:
1. **Databricks sign-in gate** — a person is invited into the TCS workspace by email and granted `CAN_USE` on just this app.
2. **RetentionGuard's own sign-in** — a separate username/password/role (`admin`/`steward`/`viewer`), created via an admin-only API endpoint. The app always reaches underlying data via its own service-principal identity, so a person's Databricks access level has no bearing on what they can see inside the app — that's governed entirely by their RetentionGuard role.

Zero credentials are stored for the primary data source. A dynamically-added *secondary* data source (via the "Add a data source" UI) stores a plain-text access token for that one connection — a demo-only caveat, not hardened for production use.

## 6. Current data sources configured (this instance)

| Domain | Catalog.Schema | Notes |
|---|---|---|
| Insurance | `retguard.data` | Core Insurance tables, incl. `claim`, `claim_payment`, policy/customer tables |
| Banking | `retguard.banking` | 9-table Banking schema: `account`, `customer`, `card`, `loan`, `loan_payment`, `beneficiary`, `transaction`, `branch`, `relationship_manager` |
| Documents | UC Volumes `retguard.app.{documents,redacted,archive}` | PDF case-file documents |

Deployed app URL: `https://retguard-v05-7405616218084323.3.azure.databricksapps.com`

### Example Banking policies seeded in this build (for testable DELETE/ARCHIVE demos)
- `POL-BANK-004` — delete transactions older than 1 year (DELETE, `transaction.txn_date`, 365 days) — currently matches 147/153 rows.
- `POL-BANK-005` — archive cards once expired (ARCHIVE, `card.expiry_date`, 0-day threshold, deliberately placed on a table with no competing RETAIN rule) — currently matches 5/25 rows.
- Pre-existing `POL-BANK-002` (RETAIN, 7yr) and `POL-BANK-003` (ANONYMIZE, keyed off a genuine `beneficiary.added_date` column) remain in place as the retention/anonymisation examples.

## 7. Known limitations / maturity notes (read before an RFP compatibility claim)

- **PoC / demo maturity, not a hardened production product.** No formal compliance certification (SOC2, ISO 27001, etc.).
- **Databricks-only data plane.** A target environment not already on Databricks would need its data migrated or federated in first.
- **Dynamically-added secondary data sources** store their access token in plain text in the control-plane database.
- **No enterprise identity sync** for RetentionGuard's own user accounts — created manually via API call; Databricks-level access gate uses real workspace identity, but that's a separate system from the app's own login.
- **Single SQL Warehouse / single Lakebase project dependency** per deployment — no documented HA/multi-region failover story. The Lakebase compute endpoint can go `disabled` after extended idle periods and needs a one-time SDK call (`w.postgres.update_endpoint(...)`) to re-enable before the app will start again — a known operational quirk of this deployment, not a product feature.
- **Document governance is PDF-only.**
- **Row-level security is purpose-built** (country/region jurisdiction masking), not a general-purpose RLS engine.
- **Multi-tenant "organization" branding is cosmetic**, not a data-isolation boundary — it changes logo/colour/name shown in the UI; it does not partition which rows/policies a given login can see (that's governed by domain + role, independently).

## 8. Supporting artifacts (in this repo)

- `RETENTIONGUARD_V4_STATUS.md` — full build/phase log and every bug found and fixed across both the v04 and v05 (TCS) builds, including the domain-leak fix and latent rule bugs referenced above
- `RETENTIONGUARD_V04_OVERVIEW.md` — the equivalent overview document for the v04 (AWS) sibling deployment, useful for a side-by-side if the other project needs to compare both
- `RetentionGuard_v04_Architecture.pptx` — architecture deck covering the v03→v04 journey (predates the v05 port but the architecture it describes still applies)
