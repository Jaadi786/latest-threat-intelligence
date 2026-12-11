import unittest
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("engine_module", Path(__file__).resolve().parents[1] / "app" / "engine.py")
engine_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine_module)
ThreatEngine, analyze_event = engine_module.ThreatEngine, engine_module.analyze_event

class EngineTests(unittest.TestCase):
    def test_failed_login_is_high_risk(self):
        event = analyze_event({"event_type": "login_failed", "failed_attempts": 8})
        self.assertEqual(event["severity"], "HIGH")

    def test_critical_indicator(self):
        event = analyze_event({"event_type": "malware_detected"})
        self.assertEqual(event["severity"], "CRITICAL")

    def test_status_update(self):
        engine = ThreatEngine([{"source_ip":"192.0.2.1", "username":"a", "event_type":"login_failed", "failed_attempts":12}])
        self.assertEqual(engine.update_status(1, "RESOLVED")["status"], "RESOLVED")
        self.assertIsNone(engine.update_status(99, "RESOLVED"))

if __name__ == '__main__': unittest.main()
