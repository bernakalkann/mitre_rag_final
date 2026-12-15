"""Verify independent source failures and shared export shape."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from mitre_final import service
from mitre_final.rag import RagError

QUERY = "Bir uç nokta alarmında beklenmedik PowerShell etkinliği görüldü."
ATTACK = {"query": QUERY, "results": [{"attack_id": "T1059.001"}]}
NIST = {"results": [{"id": "DE.AE-07"}], "source_url": "https://doi.org/10.6028/NIST.CSWP.29"}


class AnalysisServiceTests(unittest.TestCase):
    def setUp(self):
        self.attack = self.enterContext(patch("mitre_final.search.search", return_value=ATTACK))
        self.nist = self.enterContext(patch("mitre_final.nist.search_nist", return_value=NIST))

    def test_both_sources_keep_original_export_structure(self):
        response = service.analyze(QUERY, k=5)
        self.assertEqual(response["export"], {**ATTACK, "nist_csf": NIST})
        self.assertEqual(response["attack"]["status"], "ok")
        self.assertEqual(response["nist"]["status"], "ok")
        self.assertEqual(self.attack.call_args.args[2], 5)
        self.assertEqual(self.nist.call_args.kwargs["top_k"], 5)

    def test_nist_error_keeps_attack_and_existing_export_fields(self):
        self.nist.side_effect = OSError("NIST cataloğu okunamadı")
        response = service.analyze(QUERY)
        self.assertEqual(response["nist"]["status"], "error")
        self.assertEqual(response["attack"]["items"], ATTACK["results"])
        self.assertEqual(response["export"], {**ATTACK, "nist_csf": None})

    def test_ollama_error_falls_back_to_attack_candidates(self):
        with patch("mitre_final.rag.run_rag", side_effect=RagError("Ollama bağlantısı kurulamadı")):
            response = service.analyze(QUERY, mode="rag")
        self.assertEqual(response["explanation"]["status"], "error")
        self.assertEqual(response["attack"]["status"], "ok")
        self.assertEqual(response["nist"]["status"], "ok")
        self.assertEqual(response["export"], {**ATTACK, "nist_csf": NIST})
        self.attack.assert_called_once()

    def test_search_completes_while_ollama_is_generating(self):
        generating, finish = Event(), Event()
        self.attack.return_value = {
            **ATTACK,
            "results": [{**ATTACK["results"][0], "name": "PowerShell", "score": 0.8,
                         "source_url": "https://attack.mitre.org/techniques/T1059/001/",
                         "evidence_excerpt": "PowerShell commands and scripts."}],
        }

        def generate(*args):
            generating.set()
            finish.wait(5)
            raise RagError("Test generation ended")

        with patch("mitre_final.rag.LocalOllama.generate", side_effect=generate):
            with ThreadPoolExecutor(max_workers=2) as workers:
                model = workers.submit(service.analyze, QUERY, mode="rag")
                try:
                    self.assertTrue(generating.wait(2))
                    result = workers.submit(service.analyze, QUERY).result(timeout=2)
                    self.assertEqual(result["attack"]["status"], "ok")
                    self.assertFalse(model.done())
                finally:
                    finish.set()
                self.assertEqual(model.result(timeout=2)["explanation"]["status"], "error")

    def test_both_sources_failing_return_no_export(self):
        self.attack.side_effect = OSError("ATT&CK yok")
        self.nist.side_effect = OSError("NIST yok")
        response = service.analyze(QUERY)
        self.assertIsNone(response["export"])
        self.assertEqual(response["attack"]["status"], "error")
        self.assertEqual(response["nist"]["status"], "error")

    def test_live_file_questions_use_ollama_without_attack_candidates(self):
        reply = {"summary": "Dosyadaki ayar değişti.", "matches": [],
                 "additional_data_needed": ["Ayarın uygulandığına dair denetim kaydı."]}
        with patch("mitre_final.rag.LocalOllama.answer_question",
                   return_value=(reply, {"model": "test-model"})) as model:
            response = service.answer_live_file("audit_enabled: true → false", "Neyi kontrol etmeliyim?", [])
        self.assertEqual(response["model"], "test-model")
        self.assertEqual(model.call_args.kwargs, {"live_file": True})
        records = model.call_args.args[3]
        self.assertEqual([item["nist_id"] for item in records], ["PR.PS-04"])
        self.attack.assert_not_called()

    def test_file_review_surfaces_ollama_failure(self):
        event = {"comparison": {"changes": [{"key": "audit_enabled", "before": True, "after": False}]}}
        review = service.review_live_event(event)
        self.assertIn("açık → kapalı", review["finding"])
        self.assertIn("uyguladıysa", review["finding"])
        self.assertEqual([source["nist_id"] for source in review["sources"]], ["PR.PS-01", "PR.PS-04"])
        with patch("mitre_final.rag.LocalOllama.answer_question", side_effect=RagError("Model yanıt vermedi")) as model:
            with self.assertRaisesRegex(RagError, "Model yanıt vermedi"):
                service.answer_live_file("Olay", "Nasıl doğrularım?", [], event=event)
        self.assertIn("verification_steps", model.call_args.args[0])

    def test_calculator_and_theme_reviews_use_ollama_with_appropriate_sources(self):
        events = [{"kind": "app_launch", "app_name": "Hesap Makinesi"},
                  {"comparison": {"changes": [{"key": "tema", "before": "açık", "after": "koyu"}]}}]
        reply = {"summary": "Gözlenen davranış kayıtla sınırlı.", "matches": [],
                 "additional_data_needed": ["İlgili işlem kaydı."]}
        with patch("mitre_final.rag.LocalOllama.answer_question",
                   return_value=(reply, {"model": "test-model"})) as model:
            for event, nist_id in zip(events, ("DE.CM-09", "PR.PS-04"), strict=True):
                answer = service.answer_live_file("Olay", "Bu uyarıda ne oldu?", [], event=event)
                self.assertEqual(answer["model"], "test-model")
                self.assertEqual(model.call_args.args[3][0]["nist_id"], nist_id)
                self.assertEqual(model.call_args.kwargs, {"live_file": True})
            self.assertEqual(model.call_count, 2)
        self.attack.assert_not_called()

    def test_network_spike_review_uses_nist_network_monitoring_source(self):
        event = {
            "kind": "network_spike",
            "direction": "download",
            "rate_bps": 8_500_000,
            "baseline_bps": 500_000,
            "ratio": 17.0,
            "duration_seconds": 3,
            "interface": "en0",
            "top_processes": [
                {
                    "process": "com.apple.WebKit.Networking",
                    "pid": 61272,
                    "rx_bps": 8_100_000,
                    "tx_bps": 90_000,
                    "endpoints": ["23.214.12.5:443"],
                }
            ],
        }
        review = service.review_live_event(event)
        self.assertIn("8,5 MB/s", review["finding"])
        self.assertIn("com.apple.WebKit.Networking", review["finding"])
        self.assertEqual([item["nist_id"] for item in review["sources"]], ["DE.CM-01"])
        reply = {"summary": "WebKit üzerinden 443 portunda yüksek indirme gözlendi; düşük inceleme önceliği.", "matches": [],
                 "additional_data_needed": ["Hedef IP alan adı."]}
        with patch("mitre_final.rag.LocalOllama.answer_question",
                   return_value=(reply, {"model": "test-model"})) as model:
            answer = service.answer_live_file("Ağ artışı", "Bu trafik normal mi?", [], event=event)
        self.assertEqual(answer["model"], "test-model")
        self.assertEqual([item["nist_id"] for item in model.call_args.args[3]], ["DE.CM-01"])
        self.assertEqual(model.call_args.kwargs, {"network_spike": True})
        self.assertTrue(answer["checks"])
        self.attack.assert_not_called()

    def test_network_spike_three_tier_classification(self):
        cases = [
            ("normal", "Normal", "NET-WEB-01",
             {"direction": "download", "top_processes": [
                 {"process": "com.apple.WebKit.Networking", "rx_bps": 4_400_000, "tx_bps": 90_000, "endpoints": ["23.214.12.5:443"]},
                 {"process": "Python", "rx_bps": 2_000, "tx_bps": 9_000, "endpoints": []},
             ]}),
            ("normal", "Normal", "NET-WEB-01",
             {"direction": "upload", "top_processes": [
                 {"process": "com.apple.WebKit.Networking", "rx_bps": 40_000, "tx_bps": 950_000, "endpoints": ["23.214.12.5:443"]},
             ]}),
            ("app", "Uygulama", "NET-APP-01",
             {"direction": "download", "top_processes": [{"process": "Antigravity Helper", "rx_bps": 2_500_000, "tx_bps": 10_000, "endpoints": ["142.251.157.13:443"]}]}),
            ("app", "Uygulama", "NET-APP-01",
             {"direction": "upload", "top_processes": [{"process": "ChatGPT", "rx_bps": 20_000, "tx_bps": 900_000, "endpoints": ["104.18.32.47:443"]}]}),
            ("review", "İncele", "NET-PROC-01",
             {"direction": "download", "top_processes": [{"process": "curl", "rx_bps": 4_100_000, "tx_bps": 15_000, "endpoints": ["104.16.132.229:443"]}]}),
            ("review", "İncele", "NET-PORT-01",
             {"direction": "download", "top_processes": [{"process": "Antigravity Helper", "rx_bps": 2_000_000, "tx_bps": 10_000, "endpoints": ["198.51.100.4:4444"]}]}),
            ("review", "İncele", "NET-EXFIL-01",
             {"direction": "upload", "top_processes": [{"process": "unknown_daemon", "rx_bps": 5_000, "tx_bps": 1_200_000, "endpoints": ["203.0.113.5:443"]}]}),
            ("review", "İncele", "NET-EXFIL-01",
             {"direction": "download", "top_processes": [
                 {"process": "com.apple.WebKit.Networking", "rx_bps": 3_000_000, "tx_bps": 50_000, "endpoints": ["23.214.12.5:443"]},
                 {"process": "unknown_daemon", "rx_bps": 1_200_000, "tx_bps": 10_000, "endpoints": ["203.0.113.5:443"]},
             ]}),
        ]
        for level, badge, rule_id, event in cases:
            result = service.classify_network_spike(event)
            self.assertEqual((result["level"], result["badge"], result["rule_id"]), (level, badge, rule_id))

    def test_network_spike_review_highlights_triggering_process_and_ignores_unrelated_direction(self):
        mixed = {
            "kind": "network_spike",
            "direction": "download",
            "rate_bps": 6_000_000,
            "baseline_bps": 200_000,
            "ratio": 30.0,
            "duration_seconds": 3,
            "interface": "en0",
            "top_processes": [
                {"process": "com.apple.WebKit.Networking", "pid": 1001, "rx_bps": 4_000_000, "tx_bps": 20_000, "endpoints": ["23.214.12.5:443"]},
                {"process": "curl", "pid": 2002, "rx_bps": 1_800_000, "tx_bps": 10_000, "endpoints": ["104.16.132.229:443"]},
            ],
        }
        review = service.review_live_event(mixed)
        self.assertEqual(review["classification"]["rule_id"], "NET-PROC-01")
        self.assertIn("Ana süreç: curl (PID 2002", review["finding"])
        self.assertIn("curl (PID 2002)", review["checks"][0])

        opposite_only = {
            "kind": "network_spike",
            "direction": "upload",
            "rate_bps": 900_000,
            "baseline_bps": 50_000,
            "ratio": 18.0,
            "duration_seconds": 2,
            "interface": "en0",
            "top_processes": [
                {"process": "com.apple.WebKit.Networking", "pid": 3003, "rx_bps": 500_000, "tx_bps": 4_000, "endpoints": ["23.214.12.5:443"]},
            ],
        }
        unattributed = service.review_live_event(opposite_only)
        self.assertEqual(unattributed["classification"]["rule_id"], "NET-EXFIL-01")
        self.assertNotIn("Ana süreç:", unattributed["finding"])
        self.assertIn("sorumlu süreç yakalanamadı", unattributed["finding"])
