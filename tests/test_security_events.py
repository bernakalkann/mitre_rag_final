"""Exercise the P1 collector, account history and source-grounded alerts."""

import asyncio
import json
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from mitre_final import rag
import test_live_evidence
from web import live_evidence, mac_security_logs, security_audit, security_events
from web.account_store import AccountStore
from web import server
from web.server import app


class SecurityEventTests(unittest.TestCase):
    setUp = test_live_evidence.LiveEvidenceTests.setUp
    log_in = test_live_evidence.LiveEvidenceTests.log_in

    def pair_audit(self):
        code = self.client.post(self.path + "/code").json()["code"]
        device_id = str(uuid4())
        result = self.client.post(self.path + "/pair", json={"code": code, "audit_device_id": device_id})
        self.assertEqual(result.status_code, 200)
        return device_id

    def test_collection_deduplicates_and_links_original_records(self):
        self.log_in("p1@example.test")
        device_id = self.pair_audit()
        route = self.path + "/audit/logs"
        start = datetime.now(timezone.utc) - timedelta(minutes=4)
        batch = [{"timestamp": (start + timedelta(seconds=offset)).isoformat(),
                  "source": security_events.FIREWALL, "category": "socket", "level": "Info", "message": message}
                 for offset, message in enumerate(["deny inbound first", "inbound connection allowed",
                                                   "deny inbound second", "deny inbound third"])]
        with patch.object(mac_security_logs, "read_recent", return_value={"window_minutes": 15, "records": batch}) as read:
            for _ in range(2):
                live_evidence.collect_logs(app.state.live_evidence, app.state.account_store)
            self.assertEqual(read.call_count, 2)
        history = self.client.get(route).json()
        self.assertTrue(history["collection"]["active"])
        self.assertTrue(history["collection"]["last_read"])
        self.assertEqual(history["record_total"], 4)
        self.assertEqual(history["alert_total"], 1)
        alert, = history["alerts"]
        self.assertEqual(alert["device_id"], device_id)
        self.assertEqual(alert["rule_id"], "LOG-FW-01")
        self.assertEqual(alert["reference"]["id"], "APPLE-FW-SEC")
        self.assertEqual([row["message"] for row in alert["records"]],
                         ["deny inbound first", "deny inbound second", "deny inbound third"])
        self.assertTrue({record["id"] for record in alert["records"]} <= {row["id"] for row in history["records"]})

        ask = {"device_id": device_id, "alert_id": alert["id"], "question": "Bu uyarı neden oluştu?"}
        prior = [{"question": "Hangi kural?", "answer": "LOG-FW-01"}]

        def answer(context, sources, prompt):
            self.assertEqual(context["observation"]["records"], alert["records"])
            evidence = context["observation"]["evidence"]
            self.assertEqual(evidence["record_span_ms"], 3000)
            self.assertNotIn("common_executable_name", evidence)
            self.assertEqual(context["conversation"], prior)
            self.assertEqual([item["source_id"] for item in sources], ["APPLE-FW-SEC", "N1"])
            self.assertEqual(sources[1]["nist_id"], "DE.CM-01")
            return ({"summary": "Üç kayıt aynı kurala uydu.", "additional_data_needed": [],
                     "matches": [{"source_id": item["source_id"], "explanation": "İzleme bağlamı.",
                                  "evidence_quote": rag.source_quote(item)} for item in sources]}, {"model": "test-model"})

        with patch.object(rag.LocalOllama, "generate_from_sources", side_effect=answer):
            response = self.client.post(route + "/ask", json={**ask, "history": prior})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["model"], "test-model")
        self.assertEqual(len(response.json()["sources"]), 2)
        with patch.object(rag.LocalOllama, "generate_from_sources", side_effect=rag.RagError("Ollama bağlantısı yok.")):
            self.assertEqual(self.client.post(route + "/ask", json=ask).status_code, 503)

        queried = self.client.post(route + "/query", json={"question": "Son 15 dakikada güvenlik duvarı uyarıları var mı?"})
        self.assertEqual(queried.status_code, 200, queried.text)
        self.assertEqual(queried.json()["minutes"], 15)
        self.assertEqual(queried.json()["alerts"], [alert])
        self.assertEqual(queried.json()["records"], [])
        queried = self.client.post(route + "/query", json={"question": "Son 2 saatte Gatekeeper günlükleri"})
        self.assertEqual(queried.json()["record_total"], 0)
        for question in ("Günlükleri sil", "Son 90 günde kaç olay var?", "Ankara nerede?", "Dün hangi uyarılar vardı?"):
            self.assertEqual(self.client.post(route + "/query", json={"question": question}).status_code, 422)

        self.client.delete(self.path + "/device")
        stored = self.client.get(route).json()
        self.assertFalse(stored["collection"]["active"])
        self.assertEqual(stored["record_total"], 4)
        owner = self.client.get("/api/profile").json()["id"]
        reopened = AccountStore(app.state.account_store.path)
        self.assertEqual(security_events.history(reopened, owner, datetime.now(timezone.utc))["alerts"], [alert])
        self.log_in("p1-other@example.test")
        self.pair_audit()
        self.assertEqual(self.client.get(route).json()["records"], [])
        self.assertEqual(self.client.get(route).json()["alerts"], [])
        self.assertEqual(self.client.post(route + "/ask", json=ask).status_code, 404)

    def test_demo_uses_live_rule_without_adding_records_to_account_history(self):
        route = self.path + "/audit/logs"
        self.assertEqual(self.client.post(route + "/demo").status_code, 401)
        self.log_in("demo-review@example.test")
        with patch.object(mac_security_logs, "read_recent") as read:
            response = self.client.post(route + "/demo")
            read.assert_not_called()
        self.assertEqual(response.status_code, 200, response.text)
        first, final = response.json()["stages"]
        self.assertEqual((first["record_total"], first["alert_total"]), (3, 0))
        self.assertEqual((final["record_total"], final["alert_total"]), (4, 1))
        alert, = final["alerts"]
        self.assertTrue(alert["demo"])
        self.assertEqual(alert["rule_id"], "LOG-FW-01")
        self.assertEqual(len(alert["records"]), 3)
        self.assertTrue(all("deny inbound" in record["message"] for record in alert["records"]))
        question = "Bu demo uyarısı neden oluştu?"
        with patch("web.security_audit.answer_log_review", return_value={"model": "test-model"}) as review:
            asked = self.client.post(route + "/ask", json={"device_id": alert["device_id"],
                "alert_id": alert["id"], "demo_at": alert["timestamp"], "question": question})
        self.assertEqual(asked.status_code, 200, asked.text)
        self.assertEqual(review.call_args.args, (alert, question, []))
        history = self.client.get(route).json()
        self.assertEqual((history["record_total"], history["alert_total"]), (0, 0))

        chat_path = "/api/chats/" + str(uuid4())
        empty = {"status": "empty", "items": [], "error": None}
        result = {"attack": empty, "nist": empty,
                  "export": {"query": "Demo · LOG-FW-01", "log_alert": alert}}
        conversation = [{"question": "Bu uyarı neden oluştu?",
                         "answer": {"text": alert["reason"], "origin": "Demo · Olay kaydı", "sources": []}}]
        chat = {"title": "Demo · Güvenlik duvarı", "label": "Günlük Uyarısı",
                "settings": {"method": "semantic", "k": 3}, "result": result, "conversation": conversation}
        saved = self.client.put(chat_path, json=chat)
        self.assertEqual(saved.status_code, 200, saved.text)
        reopened = self.client.get(chat_path).json()
        self.assertEqual(reopened["result"]["export"]["log_alert"], alert)
        self.assertEqual(reopened["conversation"], conversation)

    def test_application_firewall_subsystem_is_collected_as_firewall(self):
        self.log_in("macos-log-source@example.test")
        self.pair_audit()
        timestamp = datetime.now(timezone.utc).isoformat()
        entries = [
            {"timestamp": timestamp, "processImagePath": "/usr/libexec/ApplicationFirewall/socketfilterfw",
             "subsystem": "com.apple.ALF.ApplicationFirewall", "category": "framework",
             "eventMessage": "ApplicationFirewall::AFGetGlobalState() firewallState: 1"},
            {"timestamp": timestamp, "processImagePath": "/usr/libexec/ApplicationFirewall/socketfilterfw",
             "subsystem": "com.apple.xpc", "category": "connection",
             "eventMessage": "invalidated because the client process either cancelled the connection or exited"},
        ]
        with patch.object(mac_security_logs.subprocess, "run", return_value=SimpleNamespace(stdout=json.dumps(entries))) as command:
            response = self.client.post(self.path + "/audit/logs")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('subsystem == "com.apple.ALF.ApplicationFirewall"', command.call_args.args[0][-1])
        record, = response.json()["records"]
        self.assertEqual(record["source"], security_events.FIREWALL)
        self.assertIn("firewallState: 1", record["message"])
        self.assertEqual(response.json()["alert_total"], 0)

    def test_native_firewall_flow_counts_block_verdict_but_not_allow_verdict(self):
        self.log_in("macos-verdict@example.test")
        self.pair_audit()
        start = datetime.now(timezone.utc) - timedelta(minutes=4)

        def flow(seconds, verdict, category="fw"):
            return {"timestamp": (start + timedelta(seconds=seconds)).isoformat(),
                    "source": security_events.FIREWALL, "category": category, "level": "Default",
                    "message": f"KNOWN APP FLOW: file:///Applications/Test.app, return known verdict: {verdict} (BlockAll set: 0)"}

        offsets = (10, 10.004, 10.019)
        records = [flow(0, 1), flow(5, 2, "framework"), *(flow(seconds, 2) for seconds in offsets[:2])]
        route = self.path + "/audit/logs"
        with patch.object(mac_security_logs, "read_recent") as read:
            read.return_value = {"window_minutes": 15, "records": records}
            self.assertEqual(self.client.post(route).json()["alert_total"], 0)
            read.return_value = {"window_minutes": 15, "records": [*records, flow(offsets[-1], 2)]}
            result = self.client.post(route).json()
        alert, = result["alerts"]
        self.assertEqual(alert["rule_id"], "LOG-FW-01")
        self.assertEqual([item["timestamp"] for item in alert["records"]],
                         [security_events.utc(start + timedelta(seconds=seconds)) for seconds in offsets])
        evidence = security_events.summarize_alert_evidence(alert)
        self.assertEqual(evidence["record_count"], 3)
        self.assertEqual(evidence["record_span_ms"], 19)
        self.assertEqual(evidence["common_executable_name"], "Test.app")

        model_answer = {"summary": "Üç kaydın tek bir deneme için süresi yetersizdir.", "matches": [],
                        "additional_data_needed": ["İstemci istek zamanını güvenlik duvarı kaydıyla karşılaştır."]}
        with patch.object(security_audit.service, "generate_evidence_answer",
                          return_value=(model_answer, {"model": "test-model"})) as generate:
            response = self.client.post(route + "/ask", json={"device_id": alert["device_id"],
                "alert_id": alert["id"], "question": security_audit.LOG_CORRELATION_QUESTION})
        self.assertEqual(response.status_code, 200, response.text)
        answer = response.json()
        self.assertIn("belirlenemiyor", answer["text"])
        self.assertNotIn("yetersizdir", answer["text"])
        self.assertEqual(answer["evidence"], evidence)
        self.assertEqual(answer["model_scope"], "additional_evidence")
        self.assertEqual(answer["additional_data_needed"], model_answer["additional_data_needed"])
        self.assertIn("hangi somut kanıtlar gerekir", generate.call_args.args[1])

    def test_correlation_separates_devices_and_discards_expired_data(self):
        self.log_in("gatekeeper@example.test")
        owner = self.client.get("/api/profile").json()["id"]
        store = app.state.account_store
        now = datetime.now(timezone.utc)
        first, second = str(uuid4()), str(uuid4())

        def record(minutes_ago, label, message="assessment denied"):
            return {"timestamp": (now - timedelta(minutes=minutes_ago)).isoformat(),
                    "source": security_events.GATEKEEPER, "category": "", "level": "Default",
                    "message": f"{message} {label}"}

        security_events.save_records(store, owner, first, [record(3, "A"), record(2, "B"), record(1, "C", "assessment allowed")], now)
        security_events.save_records(store, owner, second, [record(1, "D")], now)
        self.assertEqual(security_events.history(store, owner, now)["alert_total"], 0)
        security_events.save_records(store, owner, first, [record(1, "E")], now)
        alert, = security_events.history(store, owner, now)["alerts"]
        self.assertEqual(alert["rule_id"], "LOG-GK-01")
        self.assertEqual(alert["device_id"], first)
        later = now + timedelta(days=31)
        security_events.save_records(store, owner, first, [], later)
        with store.connect() as db:
            for table in ("security_log_records", "security_log_alerts"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_replacement_pair_cannot_receive_an_in_flight_read(self):
        self.log_in("pair-changed@example.test")
        self.pair_audit()
        route = self.path + "/audit/logs"

        def replace_before_read_finishes():
            self.pair_audit()
            return {"window_minutes": 15, "records": [{"timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": security_events.FIREWALL, "category": "", "level": "", "message": "deny inbound"}]}

        with patch.object(mac_security_logs, "read_recent", side_effect=replace_before_read_finishes):
            live_evidence.collect_logs(app.state.live_evidence, app.state.account_store)
        self.assertEqual(self.client.get(route).json()["record_total"], 0)
        self.assertIsNone(self.client.get(route).json()["collection"]["last_read"])

    def test_periodic_collector_repeats_without_browser_request(self):
        async def check_loop():
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            reads = []
            isolated = SimpleNamespace(state=SimpleNamespace(live_evidence=object(), account_store=object()))

            def collect(state, store):
                if state is not isolated.state.live_evidence:
                    return
                reads.append((state, store))
                if len(reads) == 2:
                    loop.call_soon_threadsafe(stop.set)

            with patch.object(server, "LOG_POLL_SECONDS", 0.01), patch.object(live_evidence, "collect_logs", collect):
                await asyncio.wait_for(server.collect_security_logs(isolated, stop), 2)
            self.assertEqual(reads, [(isolated.state.live_evidence, isolated.state.account_store)] * 2)

        asyncio.run(check_loop())
