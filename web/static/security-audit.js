"use strict";

const auditStates = {on: "Açık", off: "Kapalı", info: "Bilgilendirme", unknown: "Bilinmiyor",
  permission: "İzin gerekli", error: "Kontrol başarısız"};
let auditAccount = null;
let auditRequest = null;
let auditSignature = "";
let auditScanSubmitting = false;
let auditLogRequest = null;
let auditLogResult = null;
const logSources = {"com.apple.alf": "Güvenlik duvarı", syspolicyd: "Uygulama güvenliği"};

function clearAuditLogs() {
  auditLogRequest?.abort();
  auditLogRequest = null;
  auditLogResult = null;
  byId("audit-log-load").disabled = true;
  byId("audit-log-filters").hidden = true;
  byId("audit-log-source").value = "";
  byId("audit-log-search").value = "";
  byId("audit-log-entries").replaceChildren();
  byId("audit-log-status").textContent = "";
}

function auditTime(value) {
  return value ? new Date(value).toLocaleString("tr-TR") : "—";
}

function renderAudit(feed) {
  const onlineText = feed.online
    ? (feed.audit_enabled ? "Mac bağlı · Güvenlik denetimi etkin" : "Mac bağlı · Güvenlik denetimini ajanda etkinleştir")
    : (feed.paired ? "Ajan çevrimdışı · Son kaydedilen sonuçlar" : "Mac ajanını eşleştir");
  const connection = byId("audit-connection");
  const status = onlineText + (feed.scan_pending ? " · Tarama istek bekliyor" : "");
  if (connection.textContent !== status) connection.textContent = status;
  updateLiveLabel(byId("audit-log-connection"), onlineText);
  byId("audit-scan").disabled = auditScanSubmitting || !feed.online || !feed.audit_enabled || feed.scan_pending;
  if (!feed.audit_enabled) clearAuditLogs();
  byId("audit-log-load").disabled = !feed.online || !feed.audit_enabled || Boolean(auditLogRequest);
  byId("audit-meta").textContent = [
    feed.device_id && `Cihaz ${feed.device_id.slice(0, 8)}`,
    `Son tarama ${auditTime(feed.last_scan)}`, `Son ajan verisi ${auditTime(feed.last_report_at)}`,
  ].filter(Boolean).join(" · ");
  const controls = feed.controls;
  const signature = JSON.stringify([feed.device_id, controls, feed.changes]);
  if (signature === auditSignature) return;
  auditSignature = signature;
  const counts = controls.reduce((totals, control) => {
    if (control.level === "pass") totals.pass++;
    if (control.finding === "open") totals.open++;
    if (control.finding === "resolved") totals.resolved++;
    if (!["pass", "review"].includes(control.level)) totals.unavailable++;
    return totals;
  }, {pass: 0, open: 0, resolved: 0, unavailable: 0});
  byId("audit-summary").textContent = controls.length
    ? `${counts.pass} geçti · ${counts.open} açık bulgu · ${counts.resolved} çözüldü · ${counts.unavailable} doğrulanamadı`
    : "Mac ajanı ilk taramayı gönderdiğinde kontroller burada görünecek.";
  const grid = byId("audit-controls");
  const firewall = byId("firewall-control");
  const focusedControl = document.activeElement?.dataset.auditControl;
  const expanded = new Set([...byId("view-audit").querySelectorAll(".audit-control details[open]")].map(item => item.dataset.checkId));
  const cards = controls.map(control => {
    const card = element("article", undefined, "audit-control");
    card.dataset.level = control.level;
    const heading = element("header");
    heading.append(element("h3", control.id === "firewall" ? "Son ölçüm" : control.title), element("span",
      control.level === "review" ? `${control.label} · İncelenmeli`
        : control.level === "pass" ? `${control.label} · Geçti` : control.label, "audit-status"));
    card.append(heading);
    if (control.explanation) card.append(element("p", control.explanation));
    if (control.finding === "resolved") card.append(element("p", "Önceki bulgu çözüldü.", "audit-resolved"));
    if (control.previous_status) {
      card.append(element("p", `Önceki durum ${auditStates[control.previous_status]} → ${control.label}`, "muted"));
    }
    const evidence = element("details");
    evidence.dataset.checkId = control.id;
    evidence.open = expanded.has(control.id);
    evidence.append(element("summary", "Ajan kanıtı"),
      element("p", `${control.category} · ${control.rule_id} · ${auditTime(control.observed_at)}`, "muted"),
      element("code", control.method), element("p", control.evidence));
    const review = button("RAG ile incele", () => openAuditReview(control), "secondary");
    review.dataset.auditControl = control.id;
    card.append(evidence, review);
    return card;
  });
  const firewallIndex = controls.findIndex(control => control.id === "firewall");
  firewall.replaceChildren(...(firewallIndex >= 0 ? [cards[firewallIndex]] : []));
  grid.replaceChildren(...cards.filter((_, index) => index !== firewallIndex));
  byId("firewall-empty").hidden = firewallIndex >= 0;
  if (focusedControl) {
    [...byId("view-audit").querySelectorAll("[data-audit-control]")].find(item => item.dataset.auditControl === focusedControl)
      ?.focus({preventScroll: true});
  }
  const firewallChanges = feed.changes.filter(change => change.id === "firewall");
  const otherChanges = feed.changes.filter(change => change.id !== "firewall");
  const changeRow = change => {
    const row = element("li");
    row.append(element("strong", change.title), element("span",
      ` ${change.previous_label} → ${change.label} · ${auditTime(change.observed_at)}`));
    return row;
  };
  byId("firewall-history").hidden = !firewallChanges.length;
  byId("firewall-count").textContent = `(${firewallChanges.length})`;
  byId("firewall-changes").replaceChildren(...firewallChanges.map(changeRow));
  byId("audit-changes-empty").hidden = Boolean(otherChanges.length);
  byId("audit-changes").replaceChildren(...otherChanges.map(changeRow));
}

async function refreshAudit() {
  const accountId = currentAccount?.id;
  if (!accountId || (byId("view-audit").hidden && byId("view-logs").hidden)) return;
  if (auditAccount !== accountId) {
    auditSignature = "";
    auditRequest?.abort();
    auditRequest = null;
    auditAccount = accountId;
    renderAudit({controls: [], changes: []});
  }
  if (auditRequest) return;
  const request = new AbortController();
  auditRequest = request;
  const timeout = setTimeout(() => request.abort(), 5000);
  try {
    const feed = await accountRequest("/api/live-evidence/audit", {cache: "no-store", signal: request.signal});
    if (currentAccount?.id === accountId && auditRequest === request) renderAudit(feed);
  } catch {
    if (currentAccount?.id === accountId) {
      byId("audit-scan").disabled = true;
      byId("audit-log-load").disabled = true;
      byId("audit-connection").textContent = "Denetim verisi alınamadı. Panel bağlantısı tekrar kontrol edilecek.";
      updateLiveLabel(byId("audit-log-connection"), "Mac bağlantısı doğrulanamadı.");
    }
  } finally {
    clearTimeout(timeout);
    if (auditRequest === request) auditRequest = null;
  }
}

byId("audit-scan").addEventListener("click", async () => {
  if (!currentAccount || auditScanSubmitting) return;
  const error = byId("audit-error");
  error.hidden = true;
  auditScanSubmitting = true;
  byId("audit-scan").disabled = true;
  try {
    await accountRequest("/api/live-evidence/audit/scan", {method: "POST"});
    byId("audit-connection").textContent = "Tarama isteği Mac ajanına iletiliyor…";
  } catch (failure) {
    error.textContent = failure.message;
    error.hidden = false;
  } finally {
    auditScanSubmitting = false;
    refreshAudit();
  }
});

function renderAuditLogs() {
  if (!auditLogResult) return;
  const {records, window_minutes: minutes} = auditLogResult;
  const source = byId("audit-log-source").value;
  const query = byId("audit-log-search").value.trim().toLocaleLowerCase("tr-TR");
  const visible = records.filter(record => (!source || record.source === source) &&
    (!query || [record.message, record.category, record.level, record.source, logSources[record.source]]
      .join(" ").toLocaleLowerCase("tr-TR").includes(query)));
  byId("audit-log-entries").replaceChildren(...visible.map(record => {
    const row = element("li");
    const time = new Date(record.timestamp);
    const seenAt = Number.isNaN(time.valueOf()) ? record.timestamp : auditTime(time);
    const meta = [seenAt, record.category, record.level].filter(Boolean).join(" · ");
    row.append(element("strong", logSources[record.source] ?? record.source),
      element("span", meta, "log-meta muted"), element("p", record.message));
    return row;
  }));
  byId("audit-log-filters").hidden = !records.length;
  byId("audit-log-status").textContent = records.length
    ? `Son ${minutes} dakika · ${visible.length} / ${records.length} kayıt`
    : `Son ${minutes} dakikada eşleşen erişilebilir kayıt yok.`;
}

byId("audit-log-load").addEventListener("click", async event => {
  const accountId = currentAccount?.id;
  if (!accountId || auditLogRequest) return;
  const load = event.currentTarget;
  const status = byId("audit-log-status");
  const entries = byId("audit-log-entries");
  const request = new AbortController();
  auditLogRequest = request;
  auditLogResult = null;
  byId("audit-log-filters").hidden = true;
  load.disabled = true;
  entries.replaceChildren();
  status.textContent = "macOS güvenlik günlüğü okunuyor…";
  try {
    const result = await accountRequest("/api/live-evidence/audit/logs", {method: "POST", signal: request.signal});
    if (auditLogRequest !== request || currentAccount?.id !== accountId) return;
    auditLogResult = result;
    renderAuditLogs();
  } catch (error) {
    if (auditLogRequest === request && currentAccount?.id === accountId) status.textContent = error.message;
  } finally {
    if (auditLogRequest === request) {
      auditLogRequest = null;
      refreshAudit();
    }
  }
});

document.querySelector('[data-view="audit"]').addEventListener("click", refreshAudit);
document.querySelector('[data-view="logs"]').addEventListener("click", refreshAudit);
byId("audit-log-source").addEventListener("change", renderAuditLogs);
byId("audit-log-search").addEventListener("input", renderAuditLogs);
window.addEventListener("focus", refreshAudit);
setInterval(refreshAudit, 2000);
