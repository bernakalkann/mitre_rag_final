"""Verify persisted posture, reporting authorization and review grounding."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import test_live_evidence
from web import mac_security_logs, security_audit


class SecurityAuditTests(unittest.TestCase):
    setUp = test_live_evidence.LiveEvidenceTests.setUp
    log_in = test_live_evidence.LiveEvidenceTests.log_in

    def test_posture_retains_and_resolves_a_finding(self):
        self.log_in("audit@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        device_id = str(uuid4())
        pair = self.client.post(self.path + "/pair", json={"code": code, "audit_device_id": device_id}).json()
        self.assertTrue(pair["security_audit"])
        headers = {"Authorization": "Bearer " + pair["token"]}
        baseline = datetime.now(timezone.utc) - timedelta(seconds=4)
        scan_request = self.client.post(self.path + "/audit/scan").json()["request_id"]
        self.assertEqual(self.client.post(self.path + "/report", json={}, headers=headers)
                         .headers["X-MITRE-Audit-Request"], scan_request)

        def send_firewall(status, offset):
            controls = [
                {"id": key, "status": status if key == "firewall" else "permission",
                 "evidence": "Test girdisi", "method": rule[-1][0]}
                for key, rule in security_audit.DEFINITIONS.items()
            ]
            payload = {"security_scan": {"id": str(uuid4()), "request_id": scan_request,
                       "observed_at": (baseline + timedelta(seconds=offset)).isoformat(), "controls": controls}}
            for _ in range(2):
                response = self.client.post(self.path + "/report", json=payload, headers=headers)
                self.assertEqual(response.status_code, 204, response.text)
            self.assertNotIn("X-MITRE-Audit-Request", response.headers)
            feed = self.client.get(self.path + "/audit").json()
            return feed["controls"][0], feed["changes"]

        initial, changes = send_firewall("off", 0)
        self.assertEqual(initial["finding"], "open")
        self.assertEqual(changes, [])
        unavailable, changes = send_firewall("error", 1)
        self.assertEqual(unavailable["finding"], "open")
        resolved, changes = send_firewall("on", 2)
        self.assertEqual(resolved["finding"], "resolved")
        self.assertEqual(len(changes), 2)

        # Disconnect drops heartbeat state while SQLite keeps the posture and transitions.
        self.client.delete(self.path + "/device")
        stored = self.client.get(self.path + "/audit").json()
        self.assertFalse(stored["online"])
        self.assertEqual(stored["device_id"], device_id)
        self.assertEqual(stored["controls"][0]["finding"], "resolved")
        self.log_in("separate@example.test")
        self.assertEqual(self.client.get(self.path + "/audit").json()["controls"], [])
        response = self.client.post(self.path + "/audit/ask", json={
            "device_id": device_id, "check_id": "firewall", "question": "Durum nedir?",
        })
        self.assertEqual(response.status_code, 404)

    def test_source_retrieval_is_scoped_to_the_observed_check(self):
        control = {"id": "firewall", "title": "Güvenlik Duvarı", "category": "Ağ", "explanation": ""}
        result = security_audit.retrieve_sources(control, "Sistem ayarları ile nasıl doğrularım?")
        self.assertEqual(result[0]["source_id"], "APPLE-FW-HELP")
        self.assertTrue(all(item["control"] == "firewall" for item in result))

    def test_log_read_requires_paired_audit_and_distinguishes_empty_from_failure(self):
        route = self.path + "/audit/logs"
        with patch.object(mac_security_logs, "read_recent", return_value={"window_minutes": 15, "records": []}) as read:
            self.assertEqual(self.client.post(route).status_code, 401)
            self.log_in("logs@example.test")
            self.assertEqual(self.client.post(route).status_code, 409)
            read.assert_not_called()
            code = self.client.post(self.path + "/code").json()["code"]
            self.assertEqual(self.client.post(self.path + "/pair", json={"code": code, "audit_device_id": str(uuid4())})
                             .status_code, 200)
            response = self.client.post(route)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(response.json()["records"], [])
            read.side_effect = mac_security_logs.LogReadError("Günlük okunamadı.")
            self.assertEqual(self.client.post(route).status_code, 503)
