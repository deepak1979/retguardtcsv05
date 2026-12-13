-- Every RG_DATA_SOURCE's Unity Catalog schema must be explicitly granted to this app's own service
-- principal, or discovering/scanning that source from the deployed app (not a developer's own CLI
-- session) silently finds zero tables and wipes the catalog to match (see catalog._persist_catalog's
-- wipe-then-reinsert, and the "Banking domain" section of RETENTIONGUARD_V4_STATUS.md).
--
-- Find the service principal id with:
--   databricks apps get <app-name> --profile <profile> -o json   (service_principal_client_id)
-- Find the grants an already-working source has (to match) with:
--   SHOW GRANTS ON SCHEMA <catalog>.<schema>;
--
-- Usage: replace <catalog>.<schema> and <app-service-principal-id>, then run against the app's own
-- SQL warehouse (e.g. via `databricks api` / the Python SDK's statement_execution, or the SQL editor).

GRANT SELECT, USE SCHEMA, MODIFY, CREATE TABLE ON SCHEMA <catalog>.<schema> TO `<app-service-principal-id>`;

-- Applied for retguard.banking (TCS workspace) on 2026-12-13:
-- GRANT SELECT, USE SCHEMA, MODIFY, CREATE TABLE ON SCHEMA retguard.banking TO `9059e96e-8e8f-4479-bd76-f2a0ac73b182`;
