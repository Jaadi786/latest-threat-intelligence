import json
from pathlib import Path
from flask import Flask, jsonify, render_template, request, Response
from .engine import ThreatEngine


def create_app():
    app = Flask(__name__)
    sample_path = Path(__file__).resolve().parent.parent / "data" / "sample_events.json"
    seed = json.loads(sample_path.read_text()) if sample_path.exists() else []
    engine = ThreatEngine(seed)

    @app.get("/")
    def home(): return render_template("index.html")

    @app.get("/api/health")
    def health(): return jsonify({"status": "ok", "mode": "analysis demo", "message": "Analyzes sample and manually submitted security events."})

    @app.get("/api/overview")
    def overview():
        return jsonify({"stats": engine.stats(), "alerts": engine.prioritized_alerts(),
                        "events": engine.filtered_events()[:30], "analytics": engine.analytics(),
                        "graph": engine.graph_data()})

    @app.get("/api/events")
    def events():
        return jsonify(engine.filtered_events(request.args.get("q", ""),
                     request.args.get("severity", "ALL"), request.args.get("status", "ALL")))

    @app.post("/api/events")
    def add_event():
        payload = request.get_json(silent=True) or {}
        required = ("source_ip", "username", "event_type")
        if any(not str(payload.get(k, "")).strip() for k in required):
            return jsonify({"error": "Source IP, username and event type are required."}), 400
        try:
            if not (0 <= int(payload.get("failed_attempts", 0)) <= 100000): raise ValueError()
            import ipaddress
            ipaddress.ip_address(payload["source_ip"])
        except (ValueError, TypeError):
            return jsonify({"error": "Enter a valid IP address and failed-attempt count."}), 400
        return jsonify(engine.add_event(payload)), 201

    @app.patch("/api/events/<int:event_id>/status")
    def update_status(event_id):
        payload = request.get_json(silent=True) or {}
        event = engine.update_status(event_id, str(payload.get("status", "")))
        if not event: return jsonify({"error": "Event not found or status is invalid."}), 400
        return jsonify(event)

    @app.get("/api/export")
    def export_events():
        import csv, io
        output = io.StringIO()
        fields = ["id", "timestamp", "severity", "status", "event_type", "source_ip", "username", "device", "failed_attempts", "reasons"]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for event in engine.filtered_events():
            row = dict(event); row["reasons"] = "; ".join(row.get("reasons", [])); writer.writerow(row)
        return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=security-events.csv"})

    return app

app = create_app()
