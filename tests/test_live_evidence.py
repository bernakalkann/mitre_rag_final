import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from web import accounts, live_evidence
from web.account_store import AccountStore
from web.server import app


class LiveEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(accounts, "make_store", return_value=AccountStore(Path(directory) / "accounts.db")))
        self.enterContext(patch("web.server.service.warm_up", return_value={"attack": False, "nist": False}))
        async def loopback_app(scope, receive, send):
            if scope["type"] == "http":
                scope = {**scope, "client": ("127.0.0.1", 50000)}
            await app(scope, receive, send)

        self.client = self.enterContext(TestClient(loopback_app, base_url="http://127.0.0.1:8503"))
        self.path = "/api/live-evidence"

    def log_in(self, email):
        result = self.client.post("/api/auth/register", json={
            "email": email, "name": "Demo hesap", "password": "Test-account-only-2026",
        })
        self.assertEqual(result.status_code, 201, result.text)

    def test_pair_report_deduplicate_and_revoke(self):
        self.assertEqual(self.client.get(self.path).status_code, 401)
        self.log_in("owner@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        paired = self.client.post(self.path + "/pair", json={"code": code})
        self.assertEqual(paired.status_code, 200)
        self.assertEqual(self.client.post(self.path + "/pair", json={"code": code}).status_code, 401)
        headers = {"Authorization": "Bearer " + paired.json()["token"]}
        change = {"id": str(uuid4()), "filename": "demo-ayarlar.json"}

        self.log_in("other@example.test")
        for _ in range(2):
            received = self.client.post(self.path + "/report", json={"change": change}, headers=headers)
            self.assertEqual(received.status_code, 204, received.text)
        self.assertEqual(self.client.get(self.path).json()["events"], [])
        owner = self.client.post("/api/auth/login", json={
            "email": "owner@example.test", "password": "Test-account-only-2026",
        })
        self.assertEqual(owner.status_code, 200)
        feed = self.client.get(self.path).json()
        self.assertTrue(feed["online"])
        self.assertFalse(feed["code_pending"])
        self.assertEqual(len(feed["events"]), 1)
        self.assertEqual(feed["events"][0]["filename"], change["filename"])
        self.assertIn("received_at", feed["events"][0])

        invalid = {"id": str(uuid4()), "filename": "/private/demo-ayarlar.json"}
        self.assertEqual(self.client.post(self.path + "/report", json={"change": invalid}, headers=headers).status_code, 422)
        self.assertEqual(self.client.delete(self.path + "/device").status_code, 204)
        self.assertEqual(self.client.post(self.path + "/report", json={}, headers=headers).status_code, 401)
        self.assertFalse(self.client.get(self.path).json()["paired"])

    def test_pairing_code_expiration_and_local_access(self):
        self.log_in("local@example.test")
        with patch.object(live_evidence, "monotonic", return_value=0):
            code = self.client.post(self.path + "/code").json()["code"]
        with patch.object(live_evidence, "monotonic", return_value=live_evidence.PAIR_SECONDS):
            self.assertEqual(self.client.post(self.path + "/pair", json={"code": code}).status_code, 401)
        self.assertEqual(self.client.get("http://example.test" + self.path).status_code, 403)
        self.assertEqual(self.client.post(self.path + "/code", headers={"Origin": "http://example.test"}).status_code, 403)

    def test_demo_transition_reports_only_changed_fields(self):
        self.log_in("demo@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        device = self.client.post(self.path + "/pair", json={"code": code}).json()
        self.assertTrue(device["demo_comparison"])
        headers = {"Authorization": "Bearer " + device["token"]}
        before = {"tema": "koyu", "audit_enabled": True}
        after = {"tema": "koyu", "audit_enabled": False}
        change = {"id": str(uuid4()), "filename": "demo-ayarlar.json",
                  "demo_settings": {"before": before, "after": after}}
        response = self.client.post(self.path + "/report", json={"change": change}, headers=headers)
        self.assertEqual(response.status_code, 204, response.text)
        event, = self.client.get(self.path).json()["events"]
        self.assertEqual(event["comparison"], {
            "origin": "mac_agent", "audit_enabled": False,
            "changes": [{"key": "audit_enabled", "before": True, "after": False}],
        })
        self.assertNotIn("demo_settings", event)
        change["demo_settings"]["after"] = {**after, "untracked": "excluded"}
        self.assertEqual(self.client.post(self.path + "/report", json={"change": change},
                                         headers=headers).status_code, 422)

    def test_multiple_files_keep_distinct_identity_even_with_equal_names(self):
        self.log_in("multi@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        pair = self.client.post(self.path + "/pair", json={"code": code}).json()
        self.assertTrue(pair["multi_file"])
        headers = {"Authorization": "Bearer " + pair["token"]}
        files = [{"id": str(uuid4()), "filename": "settings.json"} for _ in range(2)]
        changes = [{"id": str(uuid4()), "file_id": f["id"], "filename": f["filename"]} for f in files]
        for _ in range(2):
            response = self.client.post(self.path + "/report", json={"watched_files": files, "changes": changes},
                                        headers=headers)
            self.assertEqual(response.status_code, 204, response.text)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["watched_files"], files)
        self.assertEqual([item["file_id"] for item in feed["events"]], [files[1]["id"], files[0]["id"]])
        self.assertEqual(self.client.post(self.path + "/report", json={"watched_files": files[1:]},
                                          headers=headers).status_code, 204)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["watched_files"], files[1:])
        self.assertEqual(len(feed["events"]), 2)

    def test_calculator_launch_without_watched_files(self):
        self.log_in("calculator@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        pair = self.client.post(self.path + "/pair", json={"code": code}).json()
        self.assertTrue(pair["app_launches"])
        headers = {"Authorization": "Bearer " + pair["token"]}
        launch = {"id": str(uuid4()), "bundle_id": "com.apple.calculator",
                  "observed_at": "2026-11-30T11:25:00Z"}
        for _ in range(2):
            response = self.client.post(self.path + "/report", json={"app_launches": [launch], "watched_files": []},
                                        headers=headers)
            self.assertEqual(response.status_code, 204, response.text)
        feed = self.client.get(self.path).json()
        event, = feed["events"]
        self.assertEqual(feed["watched_files"], [])
        self.assertEqual(event["kind"], "app_launch")
        self.assertEqual(event["app_name"], "Hesap Makinesi")
        self.assertEqual(event["observed_at"], "2026-11-30T11:25:00+00:00")
        self.assertTrue(pair["selected_app_launches"])
        catalog = [
            ("com.microsoft.VSCode", "VS Code"), ("com.openai.chat", "ChatGPT"),
            ("com.apple.MobileSMS", "Mesajlar"), ("com.apple.Photos", "Fotoğraflar"),
            ("com.apple.Terminal", "Terminal"), ("com.apple.systempreferences", "Sistem Ayarları"),
        ]
        apps = [{**launch, "id": str(uuid4()), "bundle_id": bundle_id, "app_name": name}
                for bundle_id, name in catalog]
        watched = [{"bundle_id": app["bundle_id"], "app_name": app["app_name"]} for app in apps]
        watched[0]["icon_png"] = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jK1sAAAAASUVORK5CYII="
        )
        response = self.client.post(self.path + "/report", json={"watched_apps": watched}, headers=headers)
        self.assertEqual(response.status_code, 204, response.text)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["watched_apps"], watched)
        self.assertEqual(len(feed["events"]), 1)
        invalid_icon = {**watched[0], "icon_png": "data:image/svg+xml,invalid"}
        self.assertEqual(self.client.post(self.path + "/report", json={"watched_apps": [invalid_icon]}, headers=headers)
                         .status_code, 422)
        response = self.client.post(self.path + "/report", json={"app_launches": apps}, headers=headers)
        self.assertEqual(response.status_code, 204, response.text)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["watched_apps"], watched)
        events = feed["events"]
        self.assertEqual([(item["bundle_id"], item["app_name"]) for item in events[:-1]], catalog[::-1])
        with patch("web.server.service.review_live_event", return_value={"status": "normal"}) as review:
            self.assertEqual(self.client.post("/api/review/live", json=events[0]).status_code, 200)
            self.assertEqual(review.call_args.args[0]["app_name"], "Sistem Ayarları")
        invalid = {**launch, "bundle_id": "/Applications/Safari.app"}
        self.assertEqual(self.client.post(self.path + "/report", json={"app_launches": [invalid]},
                                         headers=headers).status_code, 422)

    def test_installer_download_only_requires_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "MITRE-RAG-Canli-Kanit-Mac.zip"
            archive.write_bytes(b"zip fixture")
            with patch.object(live_evidence, "ARCHIVE", archive):
                response = self.client.get(self.path + "/download")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["content-type"], "application/zip")
                self.assertIn(archive.name, response.headers["content-disposition"])
                self.assertEqual(response.content, archive.read_bytes())
                self.assertEqual(self.client.get("http://example.test" + self.path + "/download").status_code, 403)
        self.assertEqual(self.client.get(self.path).status_code, 401)
        self.assertEqual(self.client.post(self.path + "/code").status_code, 401)

    def test_expanded_app_inventory_and_incremental_polling(self):
        self.log_in("inventory@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        pair = self.client.post(self.path + "/pair", json={"code": code}).json()
        self.assertEqual(pair["max_watched_apps"], 100)
        headers = {"Authorization": "Bearer " + pair["token"]}
        apps = [{"bundle_id": f"test.app.{index}", "app_name": f"Test {index}"}
                for index in range(pair["max_watched_apps"])]
        report_path = self.path + "/report"
        self.assertEqual(self.client.post(report_path, json={"watched_apps": apps}, headers=headers).status_code, 204)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["watched_apps"], apps)
        revision = feed["app_inventory_revision"]
        self.assertEqual(self.client.post(report_path, json={"watched_apps": apps}, headers=headers).status_code, 204)
        self.assertIsNone(self.client.get(self.path, params={"app_inventory": revision}).json()["watched_apps"])
        launch = {**apps[-1], "id": str(uuid4()), "observed_at": "2026-12-03T11:25:00Z"}
        self.assertEqual(self.client.post(report_path, json={"app_launches": [launch]}, headers=headers).status_code, 204)
        current = self.client.get(self.path, params={"app_inventory": revision}).json()
        self.assertIsNone(current["watched_apps"])
        self.assertEqual(current["events"][0]["bundle_id"], apps[-1]["bundle_id"])
        self.assertEqual(self.client.post(report_path, json={"watched_apps": [*apps, apps[0]]}, headers=headers)
                         .status_code, 422)
        self.assertEqual(self.client.post(report_path, json={"watched_apps": apps[:-1]}, headers=headers).status_code, 204)
        updated = self.client.get(self.path, params={"app_inventory": revision}).json()
        self.assertNotEqual(updated["app_inventory_revision"], revision)
        self.assertEqual(updated["watched_apps"], apps[:-1])
        self.client.delete(self.path + "/device")
        cleared = self.client.get(self.path, params={"app_inventory": revision}).json()
        self.assertEqual(cleared["watched_apps"], [])

    def test_network_spike_report_deduplicates_validates_and_reviews(self):
        self.log_in("network@example.test")
        code = self.client.post(self.path + "/code").json()["code"]
        pair = self.client.post(self.path + "/pair", json={"code": code}).json()
        self.assertTrue(pair["network_spikes"])
        headers = {"Authorization": "Bearer " + pair["token"]}
        spike = {
            "id": str(uuid4()),
            "observed_at": "2026-12-07T16:55:00Z",
            "direction": "upload",
            "rate_bps": 4_200_000,
            "baseline_bps": 200_000,
            "ratio": 21.0,
            "duration_seconds": 3,
            "interface": "en0",
            "top_processes": [
                {
                    "process": "python3.12",
                    "pid": 75040,
                    "rx_bps": 12_000,
                    "tx_bps": 4_050_000,
                    "endpoints": ["203.0.113.10:443"],
                }
            ],
        }
        report_path = self.path + "/report"
        self.assertEqual(self.client.post(report_path, json={"network_spikes": [spike, spike]}, headers=headers).status_code, 204)
        self.assertEqual(self.client.post(report_path, json={"network_spikes": [spike]}, headers=headers).status_code, 204)
        events = self.client.get(self.path).json()["events"]
        self.assertEqual(len(events), 1)
        stored = events[0]
        self.assertEqual(stored["kind"], "network_spike")
        self.assertEqual(stored["direction"], "upload")
        self.assertEqual(stored["rate_bps"], 4_200_000)
        self.assertEqual(stored["interface"], "en0")
        self.assertEqual(stored["top_processes"][0]["process"], "python3.12")
        self.assertEqual(stored["classification"]["level"], "review")
        self.assertEqual(stored["classification"]["rule_id"], "NET-PROC-01")

        review = self.client.post("/api/review/live", json=stored)
        self.assertEqual(review.status_code, 200, review.text)
        body = review.json()
        self.assertIn("4,2 MB/s", body["finding"])
        self.assertIn("python3.12", body["finding"])
        self.assertIn("203.0.113.10:443", body["finding"])
        self.assertEqual([item["nist_id"] for item in body["sources"]], ["DE.CM-01"])
        self.assertTrue(body["checks"])

        bad = {**spike, "id": str(uuid4()), "direction": "lateral"}
        self.assertEqual(self.client.post(report_path, json={"network_spikes": [bad]}, headers=headers).status_code, 422)
        bad_rate = {**spike, "id": str(uuid4()), "rate_bps": 0}
        self.assertEqual(self.client.post(report_path, json={"network_spikes": [bad_rate]}, headers=headers).status_code, 422)

        telemetry = {
            "sampled_at": "2026-12-07T16:55:02Z",
            "memory_used_bytes": 13_000_000_000,
            "memory_total_bytes": 25_769_803_776,
            "memory_percent": 50.4,
            "cpu_percent": 14.2,
            "disk_available_bytes": 196_000_000_000,
            "disk_total_bytes": 494_000_000_000,
            "disk_used_percent": 60.3,
            "network_rx_bps": 4_100_000,
            "network_tx_bps": 120_000,
            "network_baseline_rx_bps": 80_000,
            "network_baseline_tx_bps": 40_000,
            "network_interface": "en0",
            "active_spike_direction": "download",
            "thermal_label": "Normal",
            "uptime_label": "16s 47dk",
        }
        self.assertEqual(self.client.post(report_path, json={"system_telemetry": telemetry}, headers=headers).status_code, 204)
        feed = self.client.get(self.path).json()
        self.assertEqual(feed["telemetry"]["network_rx_bps"], 4_100_000)
        self.assertEqual(feed["telemetry"]["active_spike_direction"], "download")
        self.assertEqual(len(feed["telemetry_history"]), 1)
        self.assertEqual(feed["telemetry_history"][0]["rx_bps"], 4_100_000)
