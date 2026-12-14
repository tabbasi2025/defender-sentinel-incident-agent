# Defender & Sentinel Incident Agent

A small command-line agent that finds open Microsoft Defender XDR and Microsoft Sentinel incidents, ranks them by severity, alert count and age, and can add triage notes, assign owners, or change status, with confirmation on every write.

## Features
- Reads open incidents from Defender XDR (Microsoft Graph) and Sentinel (Azure Resource Manager).
- Ranks by severity, then alert count, then creation time.
- Read-only by default. Writes need `--apply` and a y/N confirmation (or `--yes`).
- No secrets in code. Credentials come from environment variables.

## Setup
1. In Microsoft Entra ID, register an app. Create a client secret.
2. Grant the app Microsoft Graph application permissions `SecurityIncident.Read.All` (and `SecurityIncident.ReadWrite.All` if you want writes). Grant admin consent.
3. For Sentinel, give the app the **Microsoft Sentinel Reader** role (or **Responder** for comments) on the Log Analytics workspace.
4. Copy `.env.example` to `.env` and fill it in. Load it, for example: `set -a; source .env; set +a`.
5. Install: `pip install -r requirements.txt`

## Usage
```bash
# Show the top 20 open incidents from both sources (read-only)
python incident_agent.py

# Defender only, top 10
python incident_agent.py --source defender --top 10

# Add triage notes to the top 5 (asks before each write)
python incident_agent.py --top 5 --note --apply

# Assign the top 5 Defender incidents to a user and set them In progress
python incident_agent.py --top 5 --assign analyst@contoso.com --status inProgress --apply
```

## Security notes
- Use least privilege: read-only app permission for reporting, write permission only when needed.
- Rotate the client secret on a schedule. Never commit `.env`.
- Every write prints what it will change and waits for confirmation unless `--yes` is set.

## Limits in this version
- Assign and status changes are Defender-only. Sentinel gets notes only.
- Sentinel status changes are not included yet.
- Not tested against a live tenant. Run in a test tenant first.
