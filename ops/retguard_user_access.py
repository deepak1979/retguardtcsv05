# Databricks notebook source
# RetentionGuard v05 - Self-service user access
#
# Recreated 2026-12-11: this notebook (and everything else under /Workspace/retguard) was deleted
# from outside this app, same incident as retguard_start_stop (see project memory - likely the same
# periodic workspace-wide cleanup sweep that also wiped the rglkbase Lakebase project on 2026-12-02).
# Rewritten from the original design notes, not a byte-for-byte restore.
#
# Deepak (or anyone in retguard-admins) runs this HIMSELF to grant or remove RetentionGuard access
# for anyone - edit the 3 widgets below and "Run all". Two-layer access model: being a workspace
# account holder is step one, but what actually controls both (a) whether the app will even let
# someone in and (b) which role they get is membership in one of three workspace groups:
#   retguard-admins   -> admin
#   retguard-stewards -> steward
#   retguard-viewers  -> viewer
# Those 3 groups already have CAN_USE granted on the retguard-v05 App itself (group-level ACL, set
# up once) and the app's own OBO login code maps group membership -> role on every request. So the
# ONLY step needed per person is calling this notebook with ACTION=add - nothing else to configure.

dbutils.widgets.text("USER_EMAIL", "", "USER_EMAIL")
dbutils.widgets.dropdown("ROLE", "viewer", ["admin", "steward", "viewer"], "ROLE")
dbutils.widgets.dropdown("ACTION", "add", ["add", "remove"], "ACTION (add/remove)")

USER_EMAIL = dbutils.widgets.get("USER_EMAIL").strip()
ROLE = dbutils.widgets.get("ROLE").strip().lower()
ACTION = dbutils.widgets.get("ACTION").strip().lower()

if not USER_EMAIL:
    raise ValueError("USER_EMAIL is required")
if ROLE not in ("admin", "steward", "viewer"):
    raise ValueError(f"ROLE must be admin/steward/viewer, got {ROLE!r}")
if ACTION not in ("add", "remove"):
    raise ValueError(f"ACTION must be add/remove, got {ACTION!r}")

GROUP_FOR_ROLE = {
    "admin": "retguard-admins",
    "steward": "retguard-stewards",
    "viewer": "retguard-viewers",
}
ALL_RETGUARD_GROUPS = list(GROUP_FOR_ROLE.values())
TARGET_GROUP = GROUP_FOR_ROLE[ROLE]

from databricks.sdk import WorkspaceClient
from databricks.sdk.service import iam

# No profile/token override - runs as whoever executes this notebook in the Databricks UI.
w = WorkspaceClient()


def find_user(email: str):
    matches = list(w.users.list(filter=f'userName eq "{email}"'))
    return matches[0] if matches else None


def group_by_name(name: str):
    matches = list(w.groups.list(filter=f'displayName eq "{name}"'))
    if not matches:
        raise RuntimeError(f"Group {name!r} not found in this workspace")
    return matches[0]


def is_member(group, user_id: str) -> bool:
    return any(m.value == user_id for m in (group.members or []))


def patch_group_membership(group_id: str, user_id: str, op: "iam.PatchOp"):
    w.groups.patch(
        group_id,
        schemas=[iam.PatchSchema.URN_IETF_PARAMS_SCIM_API_MESSAGES_2_0_PATCH_OP],
        operations=[iam.Patch(op=op, path="members", value=[{"value": user_id}])],
    )


user = find_user(USER_EMAIL)

if ACTION == "add":
    if user is None:
        user = w.users.create(user_name=USER_EMAIL)
        print(f"Created workspace account for {USER_EMAIL}")
    else:
        print(f"Workspace account for {USER_EMAIL} already exists")

    # Move the user out of any OTHER retguard-* group first, so nobody ends up in two roles.
    for gname in ALL_RETGUARD_GROUPS:
        if gname == TARGET_GROUP:
            continue
        g = group_by_name(gname)
        if is_member(g, user.id):
            patch_group_membership(g.id, user.id, iam.PatchOp.REMOVE)
            print(f"Removed {USER_EMAIL} from {gname}")

    target_group = group_by_name(TARGET_GROUP)
    if is_member(target_group, user.id):
        print(f"{USER_EMAIL} is already in {TARGET_GROUP} - nothing to add")
    else:
        patch_group_membership(target_group.id, user.id, iam.PatchOp.ADD)
        print(f"Added {USER_EMAIL} to {TARGET_GROUP}")

    result = f"ACTION=add done. {USER_EMAIL} -> {TARGET_GROUP} ({ROLE})"

else:  # remove
    if user is None:
        print(f"No workspace account found for {USER_EMAIL} - nothing to remove")
        result = f"ACTION=remove done. {USER_EMAIL} had no account, nothing to do"
    else:
        removed_from = []
        for gname in ALL_RETGUARD_GROUPS:
            g = group_by_name(gname)
            if is_member(g, user.id):
                patch_group_membership(g.id, user.id, iam.PatchOp.REMOVE)
                removed_from.append(gname)
                print(f"Removed {USER_EMAIL} from {gname}")
        if not removed_from:
            print(f"{USER_EMAIL} was not in any retguard-* group - nothing to remove")
        result = f"ACTION=remove done. {USER_EMAIL} removed from: {removed_from or '(none)'}"

print(result)
dbutils.notebook.exit(result)
