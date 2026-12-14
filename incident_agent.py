#!/usr/bin/env python3
"""
Defender XDR + Microsoft Sentinel incident agent.

Finds open incidents, ranks them by severity and age, and (optionally, with
confirmation) adds triage notes, assigns owners, or changes status.

Safe by default:
  * Read-only unless you pass --apply.
  * Every write asks for a y/N confirmation unless --yes is given.
  * Secrets come from environment variables only. Nothing is stored in code.

Required environment variables:
  AZ_TENANT_ID, AZ_CLIENT_ID, AZ_CLIENT_SECRET

Optional (for Sentinel):
  SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE

Graph app permissions (application): SecurityIncident.Read.All and,
for writes, SecurityIncident.ReadWrite.All.
Sentinel access needs an Azure RBAC role such as Microsoft Sentinel Reader
(read) or Microsoft Sentinel Responder (comments and updates) on the workspace.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import uuid

import msal
import requests

GRAPH = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]
ARM_SCOPE = ["https://management.azure.com/.default"]
SENTINEL_API = "2023-02-01"

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "informational": 0}


def get_token(scope: list[str]) -> str:
    tenant = os.environ["AZ_TENANT_ID"]
    app = msal.ConfidentialClientApplication(
        os.environ["AZ_CLIENT_ID"],
        authority=f"https://login.microsoftonline.com/{tenant}",
        client_credential=os.environ["AZ_CLIENT_SECRET"],
    )
    result = app.acquire_token_for_client(scopes=scope)
    if "access_token" not in result:
        raise RuntimeError(f"Token error: {result.get('error_description', result)}")
    return result["access_token"]


# ---------- Defender XDR (Microsoft Graph) ----------

def defender_incidents(token: str) -> list[dict]:
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{GRAPH}/security/incidents?$filter=status ne 'resolved'&$top=100"
    items: list[dict] = []
    while url:
        r = requests.get(url, headers=headers, timeout=30)
        r.raise_for_status()
        data = r.json()
        for inc in data.get("value", []):
            items.append({
                "source": "Defender",
                "id": inc["id"],
                "name": inc.get("displayName", ""),
                "severity": (inc.get("severity") or "informational").lower(),
                "status": inc.get("status", ""),
                "owner": (inc.get("assignedTo") or "Unassigned"),
                "created": inc.get("createdDateTime", ""),
                "alerts": len(inc.get("alerts", []) or []),
                "url": inc.get("incidentWebUrl", ""),
            })
        url = data.get("@odata.nextLink")
    return items


def defender_update(token: str, incident_id: str, body: dict) -> None:
    r = requests.patch(
        f"{GRAPH}/security/incidents/{incident_id}",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json=body, timeout=30,
    )
    r.raise_for_status()


def defender_comment(token: str, incident_id: str, text: str) -> None:
    r = requests.post(
        f"{GRAPH}/security/incidents/{incident_id}/comments",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json={"comment": text}, timeout=30,
    )
    r.raise_for_status()


# ---------- Microsoft Sentinel (Azure Resource Manager) ----------

def sentinel_base() -> str:
    sub = os.environ["SENTINEL_SUBSCRIPTION_ID"]
    rg = os.environ["SENTINEL_RESOURCE_GROUP"]
    ws = os.environ["SENTINEL_WORKSPACE"]
    return (f"{ARM}/subscriptions/{sub}/resourceGroups/{rg}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
            f"/providers/Microsoft.SecurityInsights")


def sentinel_incidents(token: str) -> list[dict]:
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{sentinel_base()}/incidents?api-version={SENTINEL_API}&$filter=properties/status ne 'Closed'"
    items: list[dict] = []
    while url:
        r = requests.get(url, headers=headers, timeout=30)
        r.raise_for_status()
        data = r.json()
        for inc in data.get("value", []):
            p = inc.get("properties", {})
            owner = (p.get("owner") or {}).get("userPrincipalName") or "Unassigned"
            items.append({
                "source": "Sentinel",
                "id": inc.get("name", ""),
                "name": p.get("title", ""),
                "severity": (p.get("severity") or "informational").lower(),
                "status": p.get("status", ""),
                "owner": owner,
                "created": p.get("createdTimeUtc", ""),
                "alerts": p.get("additionalData", {}).get("alertsCount", 0),
                "url": p.get("incidentUrl", ""),
            })
        url = data.get("nextLink")
    return items


def sentinel_comment(token: str, incident_id: str, text: str) -> None:
    url = (f"{sentinel_base()}/incidents/{incident_id}/comments/{uuid.uuid4()}"
           f"?api-version={SENTINEL_API}")
    r = requests.put(
        url,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json={"properties": {"message": text}}, timeout=30,
    )
    r.raise_for_status()


# ---------- Ranking and reporting ----------

def score(inc: dict) -> tuple:
    created = inc.get("created") or ""
    return (SEVERITY_RANK.get(inc["severity"], 0), inc.get("alerts", 0), created)


def triage_note(inc: dict) -> str:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (f"Automated triage {stamp}: severity {inc['severity']}, "
            f"{inc.get('alerts', 0)} alert(s), status {inc['status']}, owner {inc['owner']}. "
            f"Review required.")


def print_report(incidents: list[dict]) -> None:
    if not incidents:
        print("No open incidents found.")
        return
    print(f"{'#':>3}  {'Src':<8} {'Sev':<8} {'Alerts':>6}  {'Owner':<22} Title")
    for i, inc in enumerate(incidents, 1):
        print(f"{i:>3}  {inc['source']:<8} {inc['severity']:<8} {inc.get('alerts', 0):>6}  "
              f"{inc['owner'][:22]:<22} {inc['name']}")


def confirm(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    return input(f"{prompt} [y/N]: ").strip().lower() == "y"


def main() -> int:
    p = argparse.ArgumentParser(description="Defender/Sentinel incident triage agent")
    p.add_argument("--source", choices=["defender", "sentinel", "both"], default="both")
    p.add_argument("--top", type=int, default=20, help="How many incidents to show")
    p.add_argument("--note", action="store_true", help="Add a triage note to top incidents")
    p.add_argument("--assign", metavar="UPN", help="Assign top incidents to this user (Defender only)")
    p.add_argument("--status", choices=["active", "inProgress", "resolved", "redirected"],
                   help="Set Defender status on top incidents")
    p.add_argument("--apply", action="store_true",
                   help="Perform writes. Without this flag the agent only reads and reports.")
    p.add_argument("--yes", action="store_true", help="Skip per-action confirmation prompts")
    args = p.parse_args()

    incidents: list[dict] = []
    if args.source in ("defender", "both"):
        incidents += defender_incidents(get_token(GRAPH_SCOPE))
    if args.source in ("sentinel", "both") and os.environ.get("SENTINEL_WORKSPACE"):
        incidents += sentinel_incidents(get_token(ARM_SCOPE))

    incidents.sort(key=score, reverse=True)
    top = incidents[: args.top]
    print_report(top)

    wants_write = args.note or args.assign or args.status
    if not wants_write:
        return 0
    if not args.apply:
        print("\nDry run: no changes made. Add --apply to write.")
        return 0

    for inc in top:
        if args.note:
            if confirm(f"Add triage note to '{inc['name']}' ({inc['source']})?", args.yes):
                text = triage_note(inc)
                if inc["source"] == "Defender":
                    defender_comment(get_token(GRAPH_SCOPE), inc["id"], text)
                else:
                    sentinel_comment(get_token(ARM_SCOPE), inc["id"], text)
                print("  noted")
        if inc["source"] == "Defender" and (args.assign or args.status):
            body = {}
            if args.assign:
                body["assignedTo"] = args.assign
            if args.status:
                body["status"] = args.status
            if confirm(f"Update '{inc['name']}' with {body}?", args.yes):
                defender_update(get_token(GRAPH_SCOPE), inc["id"], body)
                print("  updated")
        elif args.assign or args.status:
            print(f"  skipped '{inc['name']}': assign/status is Defender-only in this version")
    return 0


if __name__ == "__main__":
    sys.exit(main())
