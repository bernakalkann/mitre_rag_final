"use strict";

const liveDialog = byId("live-dialog");
const liveEvents = byId("live-events");
const liveTime = new Intl.DateTimeFormat("tr-TR", {dateStyle: "short", timeStyle: "medium"});
let liveAccountId = null;
let liveSignature = "";
let watchedFiles = [];
let recentLiveEvents = [];
let activeLiveFile = null;
let readLiveEvents = new Set();
let livePoll = null;
let latestChange = null;

function clearLiveEvidence() {
  livePoll?.abort();
  livePoll = null;
  liveAccountId = null;
  liveSignature = "";
  watchedFiles = [];
  recentLiveEvents = [];
  activeLiveFile = null;
  readLiveEvents = new Set();
  renderLiveFiles();
  byId("live-code").textContent = "";
  byId("live-error").textContent = "";
  byId("live-download-status").hidden = true;
  byId("add-live-files-status").textContent = "";
  showLatestLiveChange(null);
  updateLiveConnection("checking", "Bağlantı kontrol ediliyor…", "Mac durumu kontrol ediliyor…");
  if (liveDialog.open) liveDialog.close();
}

function updateLiveLabel(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function updateLiveConnection(state, detail, caption = detail) {
  const indicator = byId("live-connection");
  indicator.dataset.state = state;
  updateLiveLabel(indicator, caption);
  updateLiveLabel(byId("live-status"), detail);
}

function liveChangeSummary(comparison) {
  const names = {tema: "Tema", audit_enabled: "Denetim kaydı"};
  const value = setting => typeof setting === "boolean" ? (setting ? "açık" : "kapalı") : setting;
  return comparison?.changes.map(({key, before, after}) =>
    `${names[key] ?? key}: ${value(before)} → ${value(after)}`).join(", ");
}

function liveAlertLevel(change) {
  return change.comparison && liveComparisonDecision(change.comparison) === "İncele" ? "review" : "normal";
}

function alertCountsLabel(counts) {
  return [counts.review && `${counts.review} inceleme uyarısı`, counts.normal && `${counts.normal} normal uyarı`]
    .filter(Boolean).join(", ");
}

function alertBadge(label, level) {
  const badge = element("span", label, "unread-alerts");
  badge.dataset.level = level;
  return badge;
}

function appendAlertCounts(node, counts) {
  for (const level of ["review", "normal"]) {
    const count = counts[level];
    if (count) node.append(alertBadge(count > 99 ? "99+" : String(count), level));
  }
}

function showLatestLiveChange(change) {
  latestChange = change;
  byId("live-notice").hidden = !change;
  byId("live-banner").dataset.level = change ? liveAlertLevel(change) : "empty";
  const decision = change?.comparison ? liveComparisonDecision(change.comparison) : "Dosya değişti";
  const launch = change?.kind === "app_launch";
  const title = launch ? `Normal · ${change.app_name} açıldı`
    : change ? `${decision} · ${change.filename}` : "Canlı uyarılar";
  const differences = liveChangeSummary(change?.comparison);
  const detail = change ? [launch ? "Uygulama açılışı" : differences,
    liveTime.format(new Date(change.observed_at ?? change.received_at))].filter(Boolean).join(" · ")
    : "Henüz canlı uyarı yok.";
  updateLiveLabel(byId("live-notice-title"), title);
  updateLiveLabel(byId("live-notice-detail"), detail);
}

function liveFileKey(change) {
  if (change.kind === "app_launch") return null;
  return change.file_id ?? `legacy:${change.filename}`;
}

function readLiveHistory(accountId) {
  try {
    const items = JSON.parse(localStorage.getItem(`mitre-rag.read-alerts.${accountId}`) ?? "[]");
    return new Set(Array.isArray(items) ? items.filter(id => typeof id === "string") : []);
  } catch {
    return new Set();
  }
}

function openLiveReview(change) {
  if (!analyzeLiveChange(change, change.comparison)) return;
  readLiveEvents.add(change.id);
  try {
    localStorage.setItem(`mitre-rag.read-alerts.${liveAccountId}`, JSON.stringify([...readLiveEvents].slice(-400)));
  } catch {
    // The read state remains active for this tab.
  }
  activeLiveFile = liveFileKey(change);
  renderLiveFiles();
}

function renderLiveFiles() {
  const files = new Map(watchedFiles.map(file => [file.id, {...file, active: true}]));
  const countsByFile = new Map();
  const total = {review: 0, normal: 0};
  for (const event of recentLiveEvents) {
    const key = liveFileKey(event);
    const level = liveAlertLevel(event);
    total[level]++;
    if (key === null) continue;
    if (!files.has(key)) files.set(key, {id: key, filename: event.filename, active: false});
    const counts = countsByFile.get(key) ?? {review: 0, normal: 0};
    counts[level]++;
    countsByFile.set(key, counts);
  }
  const headerCounts = byId("live-alert-counts");
  headerCounts.replaceChildren();
  appendAlertCounts(headerCounts, total);
  const alertLabel = ["Tüm uyarılar", alertCountsLabel(total)].filter(Boolean).join(" · ");
  const alertButton = byId("live-alert-button");
  alertButton.setAttribute("aria-label", alertLabel);
  alertButton.title = alertLabel;
  byId("watched-count").textContent = files.size ? `(${watchedFiles.length})` : "";
  if (activeLiveFile && !files.has(activeLiveFile)) activeLiveFile = null;
  const controls = byId("watched-files");
  const focusedKey = controls.contains(document.activeElement) ? document.activeElement.dataset.fileKey : null;
  const nameCounts = new Map();
  const nameIndex = new Map();
  for (const {filename} of files.values()) nameCounts.set(filename, (nameCounts.get(filename) ?? 0) + 1);
  const fileOptions = [{id: null, filename: "Tümü", displayName: "Tümü"}, ...[...files.values()].map(file => {
    const position = (nameIndex.get(file.filename) ?? 0) + 1;
    nameIndex.set(file.filename, position);
    return {...file, displayName: nameCounts.get(file.filename) > 1 ? `${file.filename} (${position})` : file.filename};
  })];
  controls.replaceChildren(...fileOptions.map(file => {
    const counts = file.id === null ? total : countsByFile.get(file.id) ?? {};
    const control = button(undefined, () => {
      activeLiveFile = file.id;
      renderLiveFiles();
    }, "watched-file");
    control.dataset.fileKey = file.id ?? "";
    control.setAttribute("aria-pressed", String(activeLiveFile === file.id));
    const visual = element("span", undefined, "watched-file-visual");
    visual.setAttribute("aria-hidden", "true");
    const icon = element("span", undefined, file.id === null ? "watched-file-icon folder-icon" : "watched-file-icon");
    const badges = element("span", undefined, "alert-counts");
    appendAlertCounts(badges, counts);
    visual.append(icon, badges);
    const name = element("span", file.displayName, "watched-file-name");
    name.title = file.displayName;
    control.append(visual, name);
    if (file.active === false) control.append(element("small", "Geçmiş", "muted"));
    control.setAttribute("aria-label", [file.displayName, file.active === false && "Geçmiş", alertCountsLabel(counts)]
      .filter(Boolean).join(" · "));
    return control;
  }));
  if (focusedKey !== null) {
    [...controls.children].find(control => control.dataset.fileKey === focusedKey)?.focus({preventScroll: true});
  }
  byId("watched-empty").hidden = Boolean(files.size);
  controls.hidden = !files.size;
  const matching = activeLiveFile ? recentLiveEvents.filter(event => liveFileKey(event) === activeLiveFile) : recentLiveEvents;
  byId("live-event-heading").textContent = activeLiveFile
    ? fileOptions.find(file => file.id === activeLiveFile).displayName + " uyarıları" : "Tüm uyarılar";
  byId("live-empty").hidden = Boolean(matching.length);
  liveEvents.replaceChildren(...matching.map(change => {
    const entry = element("li", undefined, "live-event");
    const level = liveAlertLevel(change);
    entry.dataset.level = level;
    const details = element("div");
    const launch = change.kind === "app_launch";
    const name = element("strong", launch ? `${change.app_name} açıldı` : change.filename);
    const badge = alertBadge(level === "review" ? "İncele" : "Normal", level);
    if (!readLiveEvents.has(change.id)) badge.setAttribute("aria-label", `${badge.textContent}, okunmamış`);
    name.append(badge);
    const description = launch ? "Uygulama açılışı" : "Dosya içeriği değişti";
    const time = liveTime.format(new Date(change.observed_at ?? change.received_at));
    details.append(name, element("p", `${description} · ${time}`, "muted"));
    const label = liveChangeSummary(change.comparison);
    if (label) details.append(element("p", label));
    entry.append(details, button("İncelemeyi aç", () => openLiveReview(change), "secondary"));
    return entry;
  }));
}

async function pollLiveEvidence() {
  const accountId = currentAccount?.id;
  if (!accountId) {
    if (liveAccountId) clearLiveEvidence();
    return;
  }
  if (liveAccountId !== accountId) {
    clearLiveEvidence();
    liveAccountId = accountId;
    readLiveEvents = readLiveHistory(accountId);
  }
  if (livePoll) return;
  const poll = new AbortController();
  livePoll = poll;
  const timeout = setTimeout(() => poll.abort(), 5000);
  try {
    const feed = await accountRequest("/api/live-evidence", {cache: "no-store", signal: poll.signal});
    if (livePoll !== poll || currentAccount?.id !== accountId) return;
    if (feed.online) updateLiveConnection("online", "Mac bağlı");
    else if (feed.paired) updateLiveConnection("offline", "Mac bağlantısı kesildi", "Mac çevrimdışı");
    else if (feed.code_pending) updateLiveConnection("waiting", "Mac uygulamasında eşleştirmeyi tamamla.", "Mac bekleniyor");
    else updateLiveConnection("unpaired", "Mac eşleştirilmedi");
    byId("live-download").hidden = !feed.download_ready;
    byId("live-build-help").hidden = feed.download_ready;
    byId("live-unpair").disabled = !feed.paired;
    if (!feed.code_pending && !byId("live-pair").disabled) byId("live-code").textContent = "";
    const files = feed.watched_files ?? [];
    const signature = JSON.stringify([files, feed.events.map(event => event.id)]);
    if (signature !== liveSignature) {
      liveSignature = signature;
      watchedFiles = files;
      recentLiveEvents = feed.events;
      renderLiveFiles();
      showLatestLiveChange(recentLiveEvents[0] ?? null);
    }
  } catch (error) {
    if (livePoll === poll && currentAccount?.id === accountId) {
      const detail = poll.signal.aborted ? "Panel yanıt vermedi. Bağlantı tekrar kontrol edilecek." : error.message;
      updateLiveConnection("error", detail, "Mac durumu alınamadı");
    }
  } finally {
    clearTimeout(timeout);
    if (livePoll === poll) livePoll = null;
  }
}

byId("open-live").addEventListener("click", () => {
  pollLiveEvidence();
  liveDialog.showModal();
});
byId("add-live-files").addEventListener("click", () => {
  byId("add-live-files-status").textContent = "Safari sorarsa Mac uygulamasını açmayı onayla. Dosya seçici açılmazsa MITRE-RAG Canlı Kanıt’ı İndirilenler’den açıp tekrar dene.";
});
byId("live-alert-button").addEventListener("click", () => {
  activeLiveFile = null;
  renderLiveFiles();
  openView("alerts");
  const heading = byId("live-event-heading");
  heading.focus({preventScroll: true});
  heading.scrollIntoView({block: "nearest"});
});
byId("live-notice").addEventListener("click", () => {
  if (latestChange) openLiveReview(latestChange);
});
byId("close-live").addEventListener("click", () => liveDialog.close());
byId("live-download").addEventListener("click", () => {
  byId("live-download-frame").src = `/api/live-evidence/download?request=${Date.now()}`;
  const notice = byId("live-download-status");
  notice.textContent = "Paketi Safari’nin İndirilenler bölümünden açabilirsin.";
  notice.hidden = false;
});
for (const [id, route, method] of [
  ["live-pair", "code", "POST"], ["live-unpair", "device", "DELETE"],
]) {
  byId(id).addEventListener("click", async () => {
    const accountId = currentAccount?.id;
    if (!accountId) return;
    byId(id).disabled = true;
    byId("live-error").textContent = "";
    try {
      const result = await accountRequest("/api/live-evidence/" + route, {method});
      if (currentAccount?.id !== accountId) return;
      byId("live-code").textContent = result ? result.code : "";
      await pollLiveEvidence();
    } catch (error) {
      if (currentAccount?.id === accountId) byId("live-error").textContent = error.message;
    } finally {
      byId(id).disabled = false;
    }
  });
}

setInterval(pollLiveEvidence, 1200);
window.addEventListener("focus", pollLiveEvidence);
window.addEventListener("pageshow", pollLiveEvidence);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) pollLiveEvidence();
});
