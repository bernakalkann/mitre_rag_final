"""Shared local analysis workflow for both MITRE-RAG interfaces."""
import json
import os
from pathlib import Path
from threading import Lock
from time import monotonic

from . import nist, rag, search

ROOT = Path(__file__).resolve().parents[1]
INDEX_DIR = ROOT / "data/index"
SEMANTIC = "Anlamsal arama"
RAG = "Kaynaklı açıklama (RAG)"
MODE_LABELS = {
    "semantic": SEMANTIC,
    "bm25": "Anahtar kelime (BM25)",
    "hybrid": "Hibrit arama",
    "rag": RAG,
}
DEFAULT_K = 3
EXAMPLES = {
    "PowerShell": "Güvenlik ekibi, bir Windows uç noktasında PowerShell üzerinden şüpheli bir betik çalıştırıldığını gözlemledi.",
    "Zamanlanmış görev": "An endpoint alert reported a new Windows scheduled task associated with a suspicious executable at user logon.",
    "Kimlik bilgilerine erişim": "Endpoint telemetry recorded an unexpected process accessing LSASS memory.",
    "Yetersiz bağlam": "Kullanıcı bilgisayarında hesap makinesini açtı.",
}
SEARCH_ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError, ImportError)
_SEARCH_LOCK = Lock()
_MODEL_LOCK = Lock()
os.environ.setdefault("HF_HOME", str(ROOT / "data/model_cache"))


def generate_evidence_answer(observation, question, sources, prompt, history=()):
    with _MODEL_LOCK:
        return rag.LocalOllama().generate_from_sources(
            {"observation": observation, "question": question, "conversation": list(history)}, sources, prompt,
        )


def read_attack_manifest(index_dir=INDEX_DIR):
    try:
        manifest = json.loads((Path(index_dir) / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return manifest if isinstance(manifest, dict) else {}


def analyze(text, mode="semantic", k=DEFAULT_K, *, index_dir=INDEX_DIR, attack_method="semantic"):
    if not text.strip():
        raise ValueError("Analiz için bir olay açıklaması yazın.")
    if mode not in MODE_LABELS or attack_method not in search.SEARCH_METHODS or not 1 <= k <= 10:
        raise ValueError("Analiz modu veya aday sayısı geçersiz.")

    started = monotonic()
    manifest = read_attack_manifest(index_dir)
    attack_result, nist_result, explanation, errors = None, None, None, {}
    with _SEARCH_LOCK:
        try:
            nist_result = nist.search_nist(text, top_k=k,
                                           model_id=manifest.get("model_id") or search.DEFAULT_MODEL,
                                           revision=manifest.get("model_revision") or nist.DEFAULT_REVISION)
        except SEARCH_ERRORS as exc:
            errors["nist"] = str(exc)

    if mode == "rag":
        try:
            with _MODEL_LOCK:
                attack_result = rag.run_rag(text, index_dir, k, offline=True,
                                            method=attack_method, search_lock=_SEARCH_LOCK)
            explanation = {"status": "ok", "text": attack_result["summary"],
                           "sources": attack_result["matches"],
                           "additional_data_needed": attack_result["additional_data_needed"],
                           "error": None}
        except SEARCH_ERRORS as exc:
            explanation = {"status": "error", "text": None, "sources": [], "error": str(exc)}

    if attack_result is None:
        with _SEARCH_LOCK:
            try:
                method = attack_method if mode == "rag" else mode
                method_options = {"method": method} if method != "semantic" else {}
                attack_result = search.search(index_dir, text, k, offline=True, **method_options)
            except SEARCH_ERRORS as exc:
                errors["attack"] = str(exc)

    attack_items = (attack_result.get("retrieved_sources", attack_result.get("results", []))
                    if attack_result is not None else [])
    nist_items = nist_result["results"] if nist_result is not None else []
    export = None
    if attack_result is not None or nist_result is not None:
        export = {**(attack_result if attack_result is not None else {"query": text, "results": []}),
                  "nist_csf": nist_result}

    return {"attack": source_state(attack_items, errors.get("attack")),
            "nist": source_state(nist_items, errors.get("nist")),
            "explanation": explanation, "export": export, "duration_ms": round((monotonic() - started) * 1000)}


def answer_question(incident, question, history, method="semantic", k=DEFAULT_K):
    """Retrieve trusted local records for the case before answering a follow-up."""
    result = analyze(incident, method, k)
    sources = rag.build_sources(result["attack"]["items"])
    nist_items = result["nist"]["items"]
    if nist_items:
        reference = result["export"]["nist_csf"]
        sources.extend({"source_id": f"N{i}", "nist_id": item["id"], "name": item["category"],
                        "excerpt": item["description"], "source_url": reference["source_url"]}
                       for i, item in enumerate(nist_items, start=1))
    if not sources:
        raise rag.RagError("Bu olay için dayanak alınamadı. Olay metnini ve arama kaynaklarını kontrol edin.")
    return _generate_followup(incident, question, history, sources)


def live_nist_sources(*ids):
    try:
        catalog = json.loads(nist.CATALOG_PATH.read_bytes())
        records = {record["id"]: record for record in catalog["outcomes"]}
        return [{"source_id": f"N{index}", "nist_id": key, "name": records[key]["category"],
                 "excerpt": records[key]["description"], "source_url": catalog["source_url"]}
                for index, key in enumerate(ids, start=1)]
    except (OSError, TypeError, ValueError, KeyError) as exc:
        raise rag.RagError("Canlı olay incelemesi için NIST kaydı yüklenemedi.") from exc


_NET_CLI_TOOLS = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp",
    "sftp", "rsync", "bash", "zsh", "sh", "osascript", "ruby", "perl", "php", "ftp", "tftp",
}
_NET_BROWSERS_OS = (
    "safari", "webkit", "chrome", "firefox", "edge", "brave", "opera",
    "softwareupdate", "nsurlsessiond", "appstore", "storedownloadd", "cloudd", "mobileasset",
)
_NET_KNOWN_APPS = (
    "antigravity", "language_server", "chatgpt", "codex", "claude", "cursor",
    "vscode", "code helper", "electron", "studio", "qemu", "ollama", "llama",
    "whatsapp", "slack", "discord", "spotify", "zoom", "teams", "telegram",
    "docker", "postman", "dbeaver", "xcode", "git-remote-https",
)


def _extract_remote_ports(procs):
    ports = []
    for proc in procs:
        for endpoint in proc.get("endpoints") or []:
            if ":" not in endpoint:
                continue
            raw_port = endpoint.rsplit(":", 1)[-1]
            if raw_port.isdigit():
                port = int(raw_port)
                if port not in ports:
                    ports.append(port)
    return ports


def _is_cli_process(name):
    low = name.strip().lower()
    if low in _NET_CLI_TOOLS or low.startswith("python"):
        return True
    return False


def _is_browser_or_os_process(name):
    low = name.strip().lower()
    return any(token in low for token in _NET_BROWSERS_OS)


def _is_known_app_process(name):
    low = name.strip().lower()
    return low == "code" or any(token in low for token in _NET_KNOWN_APPS)


def _dominant_processes(procs, direction):
    if not procs:
        return []
    key = "tx_bps" if direction == "upload" else "rx_bps"
    ranked = sorted(procs, key=lambda item: item.get(key, 0), reverse=True)
    lead_rate = ranked[0].get(key, 0)
    if lead_rate < 25_000:
        return []
    floor = max(100_000, lead_rate * 0.25)
    significant = [item for item in ranked if item.get(key, 0) >= floor]
    return significant or [ranked[0]]


def _classify_network_spike_with_lead(event):
    procs = event.get("top_processes") or []
    direction = event.get("direction", "download")
    dominant = _dominant_processes(procs, direction)

    for proc in dominant:
        name = proc.get("process", "")
        if _is_cli_process(name):
            return {
                "level": "review",
                "badge": "İncele",
                "rule_id": "NET-PROC-01",
                "category": "Komut satırı / betik aracı",
                "reason": f"{name} komut satırı/betik aracı yüksek dış ağ trafiği üretti.",
            }, proc

    for proc in dominant:
        proc_ports = _extract_remote_ports([proc])
        unusual = [port for port in proc_ports if port not in (80, 443)]
        if unusual:
            all_unusual = [port for port in _extract_remote_ports(dominant) if port not in (80, 443)]
            port_list = ", ".join(str(port) for port in all_unusual[:3])
            return {
                "level": "review",
                "badge": "İncele",
                "rule_id": "NET-PORT-01",
                "category": "Standart dışı port",
                "reason": f"Standart web portları (80/443) dışında dış port kullanımı gözlendi ({port_list}).",
            }, proc

    for proc in dominant:
        name = proc.get("process", "")
        if not _is_browser_or_os_process(name) and not _is_known_app_process(name):
            return {
                "level": "review",
                "badge": "İncele",
                "rule_id": "NET-EXFIL-01",
                "category": "Bilinmeyen süreç / beklenmeyen trafik",
                "reason": f"Tanımlı tarayıcı veya masaüstü listesinde olmayan {name} süreci yüksek dış trafik üretti.",
            }, proc

    if dominant:
        lead_proc = dominant[0]
        lead = lead_proc.get("process", "")
        if _is_browser_or_os_process(lead):
            action = "indirme" if direction == "download" else "yükleme"
            return {
                "level": "normal",
                "badge": "Normal",
                "rule_id": "NET-WEB-01",
                "category": f"Tarayıcı / sistem ({action})",
                "reason": f"{lead} bilinen tarayıcı/sistem süreci standart web portu üzerinden {action} yaptı.",
            }, lead_proc
        return {
            "level": "app",
            "badge": "Uygulama",
            "rule_id": "NET-APP-01",
            "category": "Yapay zekâ / masaüstü uygulaması",
            "reason": f"{lead} bilinen yapay zekâ/geliştirici uygulaması standart HTTPS üzerinden veri aktardı.",
        }, lead_proc

    return {
        "level": "review",
        "badge": "İncele",
        "rule_id": "NET-EXFIL-01",
        "category": "Kaynağı doğrulanamayan trafik",
        "reason": "Yüksek dış ağ trafiği gözlendi ancak sorumlu süreç yakalanamadı; inceleme önerilir.",
    }, None


def classify_network_spike(event):
    verdict, _ = _classify_network_spike_with_lead(event)
    return verdict


def _format_rate_tr(bps):
    if bps >= 1_000_000:
        return f"{bps / 1_000_000:.1f}".replace(".", ",") + " MB/s"
    if bps >= 1_000:
        return f"{bps / 1_000:.0f} KB/s"
    return f"{int(bps)} B/s"


def review_live_event(event):
    if event.get("kind") == "app_launch":
        return {"finding": f"{event['app_name']} açıldı. Kaydedilen davranış uygulama açılışıyla sınırlı.",
                "checks": [], "sources": [], "additional_data_needed": []}

    if event.get("kind") == "network_spike":
        verdict, lead = _classify_network_spike_with_lead(event)
        direction = "yükleme (upload)" if event["direction"] == "upload" else "indirme (download)"
        rate = _format_rate_tr(event["rate_bps"])
        baseline = _format_rate_tr(event["baseline_bps"])
        ratio = f"{event['ratio']:.1f}".replace(".", ",")
        iface = event["interface"]
        seconds = event["duration_seconds"]
        if lead is not None:
            lead_rate = _format_rate_tr(lead["tx_bps"] if event["direction"] == "upload" else lead["rx_bps"])
            endpoints = ", ".join(lead.get("endpoints") or [])
            endpoint_note = f" → hedef: {endpoints}" if endpoints else ""
            finding = (f"[{verdict['badge']} · {verdict['rule_id']}] {verdict['reason']} "
                       f"{iface} arayüzünde {seconds} sn süren {rate} {direction} (taban: {baseline}, {ratio}×) · "
                       f"Ana süreç: {lead['process']} (PID {lead['pid']}, {lead_rate}{endpoint_note}).")
            checks = [
                f"{lead['process']} (PID {lead['pid']}) uygulamasında bu anda başlattığın bir indirme, hız testi veya veri aktarımı olup olmadığını doğrula.",
                "Bağlanılan hedef IP/portların beklediğin servise ait olduğunu kontrol et." if endpoints
                else "Aktif bağlantıların hedef IP/port bilgisi yakalanamadı; Etkinlik Monitörü → Ağ sekmesinden bağlantıyı kontrol et.",
                "Günlükler sekmesinde aynı dakikada güvenlik duvarı engeli oluşup oluşmadığına bak.",
            ]
            missing = (["Hedef IP adresinin hangi alan adına (DNS) karşılık geldiği"]
                       if endpoints else ["Hedef IP adresi / alan adı ve bağlantı portu"])
        else:
            finding = (f"[{verdict['badge']} · {verdict['rule_id']}] {iface} arayüzünde {seconds} saniye boyunca "
                       f"{rate} {direction} trafiği gözlendi (taban çizgisi: {baseline}, {ratio}× artış). "
                       f"{verdict['reason']}")
            checks = [
                "Etkinlik Monitörü → Ağ sekmesinden aynı dakikada yüksek veri gönderen veya alan uygulamayı kontrol et.",
                "Planlı bir yazılım güncellemesi, bulut yedeklemesi veya büyük dosya aktarımı olup olmadığını doğrula.",
                "Günlükler sekmesinde aynı zaman aralığında güvenlik duvarı engeli oluşup oluşmadığını incele.",
            ]
            missing = [
                "Trafiği üreten süreç (process) adı ve PID bilgisi",
                "Hedef IP adresi veya alan adı ile bağlantı portu",
            ]
        return {
            "finding": finding,
            "classification": verdict,
            "checks": checks,
            "additional_data_needed": missing,
            "sources": live_nist_sources("DE.CM-01"),
        }

    changes = (event.get("comparison") or {}).get("changes", [])
    audit = next((change for change in changes if change["key"] == "audit_enabled"
                  and change["before"] != change["after"]), None)
    if audit is None:
        theme = next((change for change in changes if change["key"] == "tema"), None)
        if theme:
            return {"finding": f"Tema {theme['before']} → {theme['after']} olarak değişti. Denetim ayarı değişmedi.",
                    "checks": [], "sources": [], "additional_data_needed": []}
        return {"finding": "Dosya içeriği değişti. Değişen alanlar bu kayıtta bulunmuyor.",
                "checks": ["Önceki ve güncel dosya sürümlerini karşılaştır."], "sources": [],
                "additional_data_needed": ["Değişen alanlar ve değişikliğe ait uygulama kaydı"]}

    enabled = audit["after"]
    transition = "kapalı → açık" if enabled else "açık → kapalı"
    effect = ("Uygulama bu ayarı uyguladıysa denetim kayıtlarının yeniden oluşması beklenir."
              if enabled else "Uygulama bu ayarı uyguladıysa yeni denetim kayıtları eksik kalabilir.")
    return {
        "finding": f"Dosyada denetim kaydı ayarı {transition} olarak değişti. {effect}",
        "checks": ["Ayar değişikliğinin zamanı ile onaylı değişiklik kaydını karşılaştır.",
                   "Uygulamanın bu dosyayı okuduğunu ve yeni ayarı uyguladığını doğrula.",
                   "Test ortamında denetim kaydı üretmesi beklenen zararsız bir işlem yap. İşlemin zamanına ait kaydı günlükte ara."],
        "additional_data_needed": ["Uygulamanın ayarı yüklediğini gösteren kayıt",
                                   "Değişiklikten sonraki bir işleme ait uygulama günlüğü",
                                   "ATT&CK değerlendirmesi için değişikliği yapan süreç ve işlem bağlamı"],
        "sources": live_nist_sources("PR.PS-01", "PR.PS-04"),
    }


def answer_live_file(incident, question, history, *, event=None):
    if event is None:
        return _generate_followup(incident, question, history, live_nist_sources("PR.PS-04"), live_file=True)

    review = review_live_event(event)
    is_network = event.get("kind") == "network_spike"
    default_scope = ("DE.CM-01" if is_network
                     else "DE.CM-09" if event.get("kind") == "app_launch" else "PR.PS-04")
    sources = review["sources"] or live_nist_sources(default_scope)
    context = json.dumps({"observation": event, "finding": review["finding"],
                          "verification_steps": review["checks"],
                          "missing_evidence": review["additional_data_needed"]}, ensure_ascii=False)
    return {**_generate_followup(context, question, history, sources, live_file=not is_network, network_spike=is_network),
            "checks": review["checks"]}


def _generate_followup(incident, question, history, sources, *, live_file=False, network_spike=False):
    options = {"network_spike": True} if network_spike else ({"live_file": True} if live_file else {})
    with _MODEL_LOCK:
        raw, generation = rag.LocalOllama().answer_question(incident, question, history, sources, **options)
    checked = rag.validate_answer(raw, sources)
    return {"text": checked["summary"], "sources": checked["matches"],
            "additional_data_needed": checked["additional_data_needed"],
            "model": generation["model"]}


def source_state(items, error):
    return {"status": "error" if error is not None else ("ok" if items else "empty"),
            "items": items, "error": error}


def warm_up():
    """Populate offline caches without requiring Ollama for basic search."""
    result = analyze(EXAMPLES["PowerShell"], k=1)
    return {kind: result[kind]["status"] != "error" for kind in ("attack", "nist")}


def health(warmed):
    manifest = read_attack_manifest()
    try:
        artifacts = manifest["artifacts"]
        attack_ready = warmed["attack"] and all(
            search.sha256(INDEX_DIR / filename) == artifacts[filename]
            for filename in ("vectors.npy", "chunks.json", "records.json")
        )
    except (KeyError, OSError, TypeError):
        attack_ready = False
    try:
        nist_count = len(json.loads(nist.CATALOG_PATH.read_bytes())["outcomes"])
    except (KeyError, OSError, ValueError, TypeError):
        nist_count = None
    try:
        tags = rag.LocalOllama(timeout=1.5)._request("GET", "/api/tags")
        ollama = {"reachable": True, "model_ready": any(
            model.get("name") == rag.DEFAULT_LLM and model.get("digest") for model in tags["models"]
        )}
    except (rag.RagError, KeyError, TypeError, AttributeError):
        ollama = {"reachable": False, "model_ready": False}
    return {"attack_ready": attack_ready, "nist_ready": warmed["nist"] and nist_count is not None,
            "nist_count": nist_count, "ollama": ollama, "model": rag.DEFAULT_LLM}
