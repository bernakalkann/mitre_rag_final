"use strict";

const logSources = {"com.apple.alf": "Güvenlik duvarı", syspolicyd: "Uygulama güvenliği"};
const eventBoard = new EvidenceBoard("log-board");
let logAccount = null;
let logHistory = null;
let logQuery = null;
let logPoll = null;
let logAction = null;
let logMapTrigger = null;
let logSignature = "";
let logDemoStages = [];
let readLogAlerts = new Set();
let markLogsReadOnLoad = false;

function readLogAlertHistory(accountId) {
  try {
    const items = JSON.parse(localStorage.getItem(`mitre-rag.read-log-alerts.${accountId}`) ?? "[]");
    return new Set(Array.isArray(items) ? items.filter(id => typeof id === "string") : []);
  } catch {
    return new Set();
  }
}

function unreadLogAlertCount(feed) {
  if (!feed) return 0;
  const alerts = Array.isArray(feed.alerts) ? feed.alerts : [];
  const visibleUnread = alerts.filter(alert => !readLogAlerts.has(alert.id)).length;
  const overflow = Math.max(0, (feed.alert_total ?? alerts.length) - alerts.length);
  return visibleUnread + overflow;
}

function markLogAlertRead(...ids) {
  let changed = false;
  for (const id of ids) {
    if (typeof id === "string" && id && !readLogAlerts.has(id)) {
      readLogAlerts.add(id);
      changed = true;
    }
  }
  if (!changed) return;
  try {
    if (logAccount) {
      localStorage.setItem(`mitre-rag.read-log-alerts.${logAccount}`, JSON.stringify([...readLogAlerts].slice(-400)));
    }
  } catch {
    // The read state remains active for this tab.
  }
  if (logHistory) {
    showLogCollection(logHistory.collection, unreadLogAlertCount(logHistory));
    renderLogHistory();
  }
}

function markAllLogAlertsRead(feed = logHistory) {
  if (!feed?.alerts?.length) return;
  markLogAlertRead(...feed.alerts.map(alert => alert.id));
}

function closeLogMap(restoreFocus = true) {
  byId("log-map").hidden = true;
  byId("log-map-evidence").replaceChildren();
  eventBoard.render([], [], null);
  if (restoreFocus) logMapTrigger?.focus();
  logMapTrigger = null;
}

function clearAuditLogs() {
  logPoll?.abort();
  logAction?.abort();
  logPoll = logAction = logHistory = logQuery = logAccount = null;
  logSignature = "";
  logDemoStages = [];
  readLogAlerts = new Set();
  markLogsReadOnLoad = false;
  byId("log-demo-start").disabled = false;
  byId("log-demo-next").disabled = true;
  byId("log-demo-status").replaceChildren();
  byId("log-demo-alerts").replaceChildren();
  closeLogMap(false);
  byId("log-query").reset();
  byId("log-query").querySelector('button[type="submit"]').disabled = false;
  byId("log-query-reset").hidden = true;
  byId("log-read-status").hidden = true;
  byId("audit-log-load").disabled = true;
  byId("audit-log-filters").hidden = true;
  byId("audit-log-source").value = "";
  byId("audit-log-search").value = "";
  for (const id of ["audit-log-entries", "audit-log-status", "log-read-status", "log-query-status", "log-alerts", "log-alert-status"]) {
    byId(id).replaceChildren();
  }
  byId("log-alert-badge").hidden = true;
}

function logRecord(record, tag = "li") {
  const row = element(tag);
  row.append(element("strong", logSources[record.source] ?? record.source),
    element("span", [auditTime(record.timestamp), record.device_id?.slice(0, 8), record.category, record.level]
      .filter(Boolean).join(" · "), "log-meta muted"),
    element("p", record.message));
  return row;
}

function showLogMap(alert, trigger) {
  logMapTrigger = trigger;
  if (!alert.demo) markLogAlertRead(alert.id);
  const pane = byId("log-map");
  const details = byId("log-map-evidence");
  const heading = byId("log-map-title");
  heading.textContent = `${alert.demo ? "Demo · " : ""}${alert.title}`;
  const showRule = () => details.replaceChildren(element("strong", alert.rule_id), element("p", alert.reason),
    element("p", "Bu uyarı, inceleme gerektiren bir kayıt örüntüsünü gösterir.", "muted"));
  const showSource = () => details.replaceChildren(element("strong", alert.reference.title),
    officialLink(alert.reference.url, "Apple kaynağını aç"));
  const cards = [
    {id: "rule", type: "analysis", label: "Şüpheli olay", code: alert.rule_id, text: alert.title, x: 262, y: 108, action: showRule},
    {id: "source", type: "reference", label: "Apple kaynağı", text: alert.reference.title, x: 526, y: 108, action: showSource},
  ];
  const links = [["rule", "source"]];
  for (const [index, record] of alert.records.entries()) {
    cards.push({id: record.id, type: "incident", label: alert.demo ? "Örnek kayıt" : "macOS kaydı", text: record.message.slice(0, 95),
      meta: auditTime(record.timestamp), x: 0, y: index * 134,
      action: () => details.replaceChildren(logRecord(record, "article"))});
    links.push([record.id, "rule"]);
  }
  pane.hidden = false;
  eventBoard.render(cards, links, null);
  showRule();
  heading.focus();
  heading.scrollIntoView({block: "nearest"});
}

function renderLogRecords() {
  const feed = logQuery ?? logHistory;
  if (!feed) return;
  const source = byId("audit-log-source").value;
  const query = byId("audit-log-search").value.trim().toLocaleLowerCase("tr-TR");
  const records = feed.records.filter(record => (!source || record.source === source) &&
    (!query || [record.message, record.category, record.level, record.source, logSources[record.source]]
      .join(" ").toLocaleLowerCase("tr-TR").includes(query)));
  byId("audit-log-entries").replaceChildren(...records.map(record => logRecord(record)));
  byId("audit-log-filters").hidden = !feed.records.length;
  byId("audit-log-status").textContent = feed.record_total
    ? `${records.length} gösteriliyor · ${feed.record_total} eşleşen kayıt`
    : feed.alerts_only ? "Sorgu şüpheli olay uyarılarıyla sınırlı." : "Bu aralıkta kaydedilmiş güvenlik günlüğü yok.";
}

function logAlertRow(alert) {
  const row = element("li", undefined, "log-alert");
  const isRead = !alert.demo && readLogAlerts.has(alert.id);
  row.dataset.read = String(isRead);
  const trigger = button("Kanıt haritasını aç", () => showLogMap(alert, trigger), "secondary");
  trigger.dataset.logAlert = alert.id;
  const chat = button("Sohbette incele", () => {
    if (!alert.demo) markLogAlertRead(alert.id);
    openLogAlertReview(alert);
  }, "secondary");
  chat.dataset.logAlert = alert.id + ":chat";
  const meta = [alert.rule_id, auditTime(alert.timestamp), isRead && "İncelendi"].filter(Boolean).join(" · ");
  row.append(element("strong", `${alert.demo ? "Demo · " : ""}${alert.title}`), element("span",
    meta, "log-meta muted"), element("p", alert.reason),
    trigger, chat);
  if (logMapTrigger?.dataset.logAlert === alert.id) logMapTrigger = trigger;
  return row;
}

function renderLogHistory() {
  const feed = logQuery ?? logHistory;
  if (!feed) return;
  renderLogRecords();
  const focused = document.activeElement?.dataset.logAlert;
  byId("log-alerts").replaceChildren(...feed.alerts.map(logAlertRow));
  if (focused) [...byId("log-alerts").querySelectorAll("button")].find(item => item.dataset.logAlert === focused)?.focus();
  byId("log-alert-status").textContent = feed.alert_total
    ? `${feed.alerts.length} gösteriliyor · ${feed.alert_total} şüpheli olay` : "Bu aralıkta kural uyarısı yok.";
}

function showLogCollection(collection, alertCount) {
  const connection = collection.active
    ? (collection.last_read ? `Otomatik toplama açık · Son okuma ${auditTime(collection.last_read)}`
      : "Otomatik toplama açık · İlk okuma bekleniyor.")
    : "Otomatik toplama için Mac ajanının güvenlik denetimi açık olmalı. Kayıtlı geçmiş görüntülenebilir.";
  const detail = [connection, collection.error, collection.truncated &&
    "Son okumanın kayıt sınırına ulaşıldı. Bazı kayıtlar gösterim dışında kalmış olabilir."].filter(Boolean).join(" ");
  updateLiveLabel(byId("audit-log-connection"), detail);
  byId("audit-log-load").disabled = !collection.active || Boolean(logAction);
  const badge = byId("log-alert-badge");
  badge.hidden = !alertCount;
  badge.title = alertCount ? `${alertCount} okunmamış şüpheli olay` : "";
  updateLiveLabel(badge, alertCount > 99 ? "99+" : alertCount ? String(alertCount) : "");
}

async function refreshLogHistory() {
  const owner = currentAccount?.id;
  if (!owner) return;
  if (logAccount !== owner) {
    clearAuditLogs();
    logAccount = owner;
    readLogAlerts = readLogAlertHistory(owner);
  }
  if (logPoll) return;
  const request = new AbortController();
  logPoll = request;
  const timer = setTimeout(() => request.abort(), 5000);
  try {
    const feed = await accountRequest("/api/live-evidence/audit/logs", {cache: "no-store", signal: request.signal});
    if (currentAccount?.id !== owner || logPoll !== request) return;
    logHistory = feed;
    if (markLogsReadOnLoad) {
      markLogsReadOnLoad = false;
      markAllLogAlertsRead(feed);
    }
    showLogCollection(feed.collection, unreadLogAlertCount(feed));
    const signature = JSON.stringify([feed.record_total, feed.alert_total, feed.records.map(row => row.id), feed.alerts.map(row => row.id)]);
    if (signature !== logSignature && !logQuery) renderLogHistory();
    logSignature = signature;
  } catch {
    if (currentAccount?.id === owner && logPoll === request) {
      updateLiveLabel(byId("audit-log-connection"), "Kayıt geçmişi alınamadı. Yeniden denenecek.");
    }
  } finally {
    clearTimeout(timer);
    if (logPoll === request) logPoll = null;
  }
}

async function logRequest(route, options, status, onResult) {
  const owner = currentAccount?.id;
  if (!owner || logAction) return;
  const request = new AbortController();
  const timer = setTimeout(() => request.abort(), 12000);
  logAction = request;
  byId("audit-log-load").disabled = true;
  byId("log-demo-start").disabled = true;
  const submit = byId("log-query").querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const response = await accountRequest("/api/live-evidence/audit/logs" + route,
      {method: "POST", ...options, signal: request.signal});
    if (currentAccount?.id === owner && logAction === request) onResult(response);
  } catch (error) {
    if (currentAccount?.id === owner && logAction === request) status.textContent = error.message;
  } finally {
    clearTimeout(timer);
    if (logAction === request) {
      logAction = null;
      submit.disabled = false;
      byId("log-demo-start").disabled = false;
      refreshLogHistory();
    }
  }
}

byId("log-demo-start").addEventListener("click", () => {
  if (logAction) return;
  logDemoStages = [];
  byId("log-demo-next").disabled = true;
  byId("log-demo-alerts").replaceChildren();
  const status = byId("log-demo-status");
  status.textContent = "Örnek kayıtlar kuralla karşılaştırılıyor…";
  logRequest("/demo", {}, status, ({stages}) => {
    logDemoStages = stages;
    status.textContent = `2 engel ve 1 izin kaydı · ${stages[0].alert_total} uyarı`;
    byId("log-demo-next").disabled = false;
  });
});

byId("log-demo-next").addEventListener("click", () => {
  const result = logDemoStages[1];
  if (!result) return;
  byId("log-demo-next").disabled = true;
  byId("log-demo-status").textContent = `3 engel ve 1 izin kaydı · ${result.alert_total} uyarı`;
  byId("log-demo-alerts").replaceChildren(...result.alerts.map(logAlertRow));
});

function showLogQuery(result, summary) {
  closeLogMap(false);
  byId("audit-log-source").value = "";
  byId("audit-log-search").value = "";
  logQuery = result;
  byId("log-query-reset").hidden = false;
  byId("log-query-status").textContent = summary;
  renderLogHistory();
}

function restoreLogHistory() {
  const hadQuery = Boolean(logQuery);
  logQuery = null;
  byId("log-query").reset();
  byId("log-query-reset").hidden = true;
  byId("log-query-status").textContent = "";
  if (hadQuery) closeLogMap(false);
  renderLogHistory();
}

byId("audit-log-load").addEventListener("click", () => {
  if (logAction) return;
  const status = byId("log-read-status");
  status.hidden = false;
  status.textContent = "macOS kayıtları okunuyor…";
  logRequest("", {}, status, result => {
    restoreLogHistory();
    status.textContent = `Okuma aralığı: son ${result.window_minutes} dakika · ${result.record_total} kayıt · ${result.alert_total} uyarı`;
  });
});

byId("log-query").addEventListener("submit", event => {
  event.preventDefault();
  const question = byId("log-question").value.trim();
  if (!question) return;
  const status = byId("log-query-status");
  status.textContent = "Yerel kayıt geçmişi sorgulanıyor…";
  logRequest("/query", jsonRequest("POST", {question}), status, result => {
    const scope = [`Son ${result.minutes} dakika`, result.source ? logSources[result.source] : "Tüm kaynaklar"];
    if (!result.alerts_only) scope.push(`${result.record_total} kayıt`);
    scope.push(`${result.alert_total} uyarı`);
    showLogQuery(result, scope.join(" · "));
  });
});

byId("log-query-reset").addEventListener("click", () => {
  restoreLogHistory();
  byId("log-question").focus();
});
byId("log-map-close").addEventListener("click", () => closeLogMap());
byId("audit-log-source").addEventListener("change", renderLogRecords);
byId("audit-log-search").addEventListener("input", renderLogRecords);
document.querySelector('[data-view="logs"]').addEventListener("click", () => {
  if (logHistory) markAllLogAlertsRead(logHistory);
  else markLogsReadOnLoad = true;
  refreshLogHistory();
});
window.addEventListener("focus", refreshLogHistory);
setInterval(refreshLogHistory, 5000);
