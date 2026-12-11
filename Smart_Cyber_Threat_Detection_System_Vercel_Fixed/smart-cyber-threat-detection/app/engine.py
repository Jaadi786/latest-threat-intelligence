from datetime import datetime, timezone
from collections import Counter
import ipaddress

SEVERITY_SCORE = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def analyze_event(event):
    """Apply transparent defensive rules to one security event."""
    e = dict(event)
    failed = max(0, int(e.get("failed_attempts", 0) or 0))
    kind = str(e.get("event_type", "unknown")).lower().strip()
    reasons, score = [], 1
    if kind in ("login_failed", "failed_login") and failed >= 5:
        score = 4 if failed >= 10 else 3
        reasons.append(f"{failed} failed login attempts")
    if kind in ("privilege_change", "admin_login", "permission_granted"):
        score = max(score, 3)
        reasons.append("Sensitive account or permission activity")
    if e.get("known_bad_ip"):
        score = 4
        reasons.append("Source matched the configured demonstration threat list")
    if e.get("after_hours"):
        score = max(score, 2)
        reasons.append("Activity outside configured business hours")
    if kind in ("malware_detected", "ransomware_indicator", "data_exfiltration"):
        score = 4
        reasons.append("High-risk security event signature")
    if not reasons:
        reasons.append("No configured high-risk rule matched")
    e.update({"severity": next(k for k, v in SEVERITY_SCORE.items() if v == score),
              "score": score, "reasons": reasons,
              "timestamp": e.get("timestamp") or datetime.now(timezone.utc).isoformat(),
              "status": e.get("status", "OPEN")})
    return e


class ThreatEngine:
    def __init__(self, seed_events=None):
        self.events = []
        self.next_id = 1
        for event in seed_events or []:
            self.add_event(event)

    def add_event(self, raw):
        event = analyze_event(raw)
        event["id"] = self.next_id
        self.next_id += 1
        self.events.append(event)
        return event

    def update_status(self, event_id, status):
        allowed = {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
        if status not in allowed:
            return None
        for event in self.events:
            if event["id"] == event_id:
                event["status"] = status
                return event
        return None

    def filtered_events(self, query="", severity="ALL", status="ALL"):
        q = query.lower().strip()
        result = []
        for e in self.events:
            searchable = " ".join(str(e.get(k, "")) for k in ("source_ip", "username", "device", "event_type", "id")).lower()
            if q and q not in searchable: continue
            if severity != "ALL" and e["severity"] != severity: continue
            if status != "ALL" and e["status"] != status: continue
            result.append(e)
        return sorted(result, key=lambda x: (x["score"], x["timestamp"]), reverse=True)

    def prioritized_alerts(self):
        return [e for e in self.filtered_events() if e["score"] >= 3][:12]

    def stats(self):
        counts = Counter(e["severity"] for e in self.events)
        return {"total_events": len(self.events),
                "total_alerts": sum(counts[s] for s in ("HIGH", "CRITICAL")),
                "critical_alerts": counts["CRITICAL"],
                "open_alerts": sum(1 for e in self.events if e["score"] >= 3 and e["status"] == "OPEN"),
                "unique_ips": len({e.get("source_ip", "unknown") for e in self.events}),
                "severity_counts": {s: counts[s] for s in SEVERITY_SCORE},
                "status_counts": dict(Counter(e["status"] for e in self.events))}

    def analytics(self):
        by_type = Counter(e.get("event_type", "unknown") for e in self.events)
        by_ip = Counter(e.get("source_ip", "unknown") for e in self.events)
        return {"event_types": [{"label": k, "value": v} for k, v in by_type.most_common(6)],
                "top_sources": [{"label": k, "value": v} for k, v in by_ip.most_common(6)],
                "severity": self.stats()["severity_counts"]}

    def graph_data(self):
        nodes, edges, seen = [], [], set()
        for e in self.events:
            ip, user, device = (str(e.get(k, "unknown")) for k in ("source_ip", "username", "device"))
            for value, kind in ((ip, "IP ADDRESS"), (user, "USER"), (device, "DEVICE")):
                if value not in seen:
                    seen.add(value); nodes.append({"id": value, "label": value, "kind": kind})
            edges.extend([{"from": ip, "to": user}, {"from": user, "to": device}])
        return {"nodes": nodes[:45], "edges": edges[:60]}
