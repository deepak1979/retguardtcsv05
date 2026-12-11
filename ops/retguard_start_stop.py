# Databricks notebook source
# RetentionGuard v05 - Start/Stop automation
#
# Deployed at /Workspace/retguard/Usermgmt/retguard_start_stop on the TCS workspace (profile
# deepak-tcs) via `databricks workspace import ... --overwrite`. Kept here too, under version
# control, after the whole /Workspace/retguard folder tree was deleted from outside this app on
# 2026-12-11 (see project memory - likely the same periodic workspace-wide cleanup sweep that wiped
# the rglkbase Lakebase project on 2026-12-02) and had to be rewritten from scratch because no copy
# of the original source existed anywhere. Keep this file in sync with the deployed notebook if it's
# ever edited directly in the workspace, so this exact loss can't recur.
#
# Called by two Lakeflow Jobs with a single base_parameters widget, ACTION:
#   RetGuard v05 - Scheduled Start (Weekday Morning IST)  -> ACTION=start
#   RetGuard v05 - Scheduled Stop  (Weekday Evening IST)  -> ACTION=stop
#
# start: enable the Lakebase endpoint FIRST, then start the app. Order matters - starting the app
#        while the Lakebase endpoint is still disabled makes it crash-loop at boot with
#        psycopg_pool.PoolTimeout (confirmed live: that is exactly what happened when the app was
#        started manually without first re-enabling the endpoint).
# stop:  stop the app first, then disable the Lakebase endpoint, to save compute + Lakebase cost
#        overnight / over the weekend.
#
# Both branches check the app's CURRENT compute state before calling start()/stop() - w.apps.start()/
# stop() are NOT idempotent (calling start on an already-ACTIVE app raises BadRequest, confirmed live)
# - so a failed Stop one evening doesn't also break the next morning's Start.

dbutils.widgets.text("ACTION", "", "ACTION (start/stop)")
ACTION = dbutils.widgets.get("ACTION").strip().lower()
if ACTION not in ("start", "stop"):
    raise ValueError(f"ACTION must be 'start' or 'stop', got {ACTION!r}")

APP_NAME = "retguard-v05"
ENDPOINT_NAME = "projects/rglkbase/branches/production/endpoints/primary"

from databricks.sdk import WorkspaceClient
from databricks.sdk.service.postgres import FieldMask

w = WorkspaceClient()


def set_lakebase_disabled(disabled: bool) -> None:
    ep = w.postgres.get_endpoint(ENDPOINT_NAME)
    ep.spec.disabled = disabled
    w.postgres.update_endpoint(ENDPOINT_NAME, ep, FieldMask(["spec.disabled"]))
    print(f"Lakebase endpoint {ENDPOINT_NAME}: disabled={disabled}")


if ACTION == "start":
    set_lakebase_disabled(False)
    compute_state = w.apps.get(APP_NAME).compute_status.state.value
    if compute_state == "ACTIVE":
        print(f"App {APP_NAME} is already ACTIVE - nothing to start")
    else:
        w.apps.start(APP_NAME).result()
        print(f"App {APP_NAME} started")
else:
    compute_state = w.apps.get(APP_NAME).compute_status.state.value
    if compute_state == "STOPPED":
        print(f"App {APP_NAME} is already STOPPED - nothing to stop")
    else:
        w.apps.stop(APP_NAME).result()
        print(f"App {APP_NAME} stopped")
    set_lakebase_disabled(True)

app = w.apps.get(APP_NAME)
result = f"ACTION={ACTION} done. app_status={app.app_status.state} compute_status={app.compute_status.state}"
print(result)
dbutils.notebook.exit(result)
