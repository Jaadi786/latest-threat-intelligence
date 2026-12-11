# Smart Cyber Threat Detection System

A defensive cybersecurity event-analysis dashboard. The application accepts sample or analyst-submitted security events, evaluates transparent detection rules, prioritizes high-risk alerts, supports investigation status updates, and exports event records.

## Core capabilities
- Security operations dashboard with event, alert, investigation and source-IP metrics.
- Rule-based detection for repeated failed logins, sensitive account changes, demonstration threat-list matches, after-hours activity and selected high-risk event indicators.
- Severity classification: LOW, MEDIUM, HIGH and CRITICAL.
- Alert triage with OPEN, INVESTIGATING, RESOLVED and FALSE_POSITIVE statuses.
- Search and filtering by IP, account, device, event type, severity and status.
- Event type and source-IP analytics.
- Entity relationship view for source IPs, accounts and devices.
- CSV export and JSON API.

## Scope and limitations
This is a demonstration event-analysis application. It does not capture live network traffic, inspect endpoints, query commercial threat-intelligence feeds, or provide production-grade intrusion detection. Its detections depend on the events submitted and the rules configured in `app/engine.py`. Do not submit real credentials, personal logs or sensitive security data to a public deployment.

## Run locally
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python run.py
```
Open http://127.0.0.1:5000

## API
- `GET /api/health` — service status and scope.
- `GET /api/overview` — metrics, prioritized alerts, analytics and entity relationships.
- `GET /api/events?q=&severity=&status=` — search and filter events.
- `POST /api/events` — submit a security event as JSON.
- `PATCH /api/events/<id>/status` — update an investigation status.
- `GET /api/export` — download all events as CSV.

Example event:
```json
{
  "source_ip": "192.0.2.25",
  "username": "analyst",
  "device": "workstation-01",
  "event_type": "login_failed",
  "failed_attempts": 8,
  "after_hours": false
}
```

## Deploy to Vercel
This repository includes `api/index.py` as the Vercel Flask entrypoint and `vercel.json` to route incoming paths to it.

1. Push the project root (the folder containing `vercel.json`, `api/`, `app/`, and `requirements.txt`) to GitHub.
2. Import that repository into Vercel.
3. In Vercel Project Settings, set the **Root Directory** to `smart-cyber-threat-detection` only if the repository contains this project inside a parent folder. If the project files are already at the repository root, leave Root Directory as `./`.
4. Keep the framework preset as **Other** and let Vercel install dependencies from `requirements.txt`.
5. Deploy. The application entrypoint is `api/index.py`, which imports the Flask object from `app`.

You can also deploy from this project directory with `vercel` and then `vercel --prod`.

## Deploy to Render or another Python web-service host
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn run:app`

The current version stores events in memory. On Vercel, serverless instances can restart or run separately, so manually submitted events are not durable or guaranteed to be shared between requests. Use a managed database for persistent multi-user operation. Restarting the service resets manually submitted events to the sample dataset. Add a database and authentication before multi-user or production use.
