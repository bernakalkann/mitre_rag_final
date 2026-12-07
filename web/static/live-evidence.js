"use strict";

const liveDialog = byId("live-dialog");
const liveEvents = byId("live-events");
const liveTime = new Intl.DateTimeFormat("tr-TR", {dateStyle: "short", timeStyle: "medium"});
const localAppIcons = new Set(["com.apple.Notes", "com.apple.reminders", "com.apple.calculator",
  "com.apple.Terminal", "com.apple.Safari", "com.microsoft.VSCode", "com.openai.chat",
  "com.openai.codex", "com.apple.MobileSMS", "com.apple.Photos", "com.apple.systempreferences"]);
let liveAccountId = null;
let liveSignature = "";
let watchedFiles = [];
let watchedApps = [];
let appInventoryRevision = null;
let liveOnline = false;
let recentLiveEvents = [];
let activeLiveFile = null;
let activeLiveApp = null;
let readLiveEvents = new Set();
let livePoll = null;
let latestChange = null;
let toastAppId = null;
let toastEvent = null;

function clearLiveEvidence() {
  livePoll?.abort();
  livePoll = null;
  liveAccountId = null;
  liveSignature = "";
  watchedFiles = [];
  watchedApps = [];
  appInventoryRevision = null;
  liveOnline = false;
  recentLiveEvents = [];
  activeLiveFile = null;
  activeLiveApp = null;
  byId("watched-app-search").value = "";
  readLiveEvents = new Set();
  renderLiveWorkspace();
  byId("live-code").textContent = "";
  byId("live-error").textContent = "";
  byId("live-download-status").hidden = true;
  byId("add-live-files-status").textContent = "";
  showLatestLiveChange(null);
  hideAppLaunchToast();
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

function formatNetworkRate(bps) {
  if (bps >= 1_000_000) return `${new Intl.NumberFormat("tr-TR", {maximumFractionDigits: 1}).format(bps / 1_000_000)} MB/s`;
  if (bps >= 1_000) return `${Math.round(bps / 1_000)} KB/s`;
  return `${Math.round(bps)} B/s`;
}

function networkSpikeTitle(event) {
  const label = event.direction === "upload" ? "Anormal yükleme trafiği" : "Anormal indirme trafiği";
  return `${label} (${formatNetworkRate(event.rate_bps)})`;
}

function networkSpikeDetail(event) {
  const ratio = new Intl.NumberFormat("tr-TR", {maximumFractionDigits: 1}).format(event.ratio);
  return [`Tabanın ${ratio}× katı (taban ${formatNetworkRate(event.baseline_bps)})`,
    event.interface, `${event.duration_seconds} sn`].filter(Boolean).join(" · ");
}

function liveAlertLevel(change) {
  if (change.kind === "network_spike") return "review";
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
  const spike = change?.kind === "network_spike";
  const title = spike ? `İncele · ${networkSpikeTitle(change)}`
    : launch ? `Normal · ${change.app_name} açıldı`
    : change ? `${decision} · ${change.filename}` : "Canlı uyarılar";
  const differences = liveChangeSummary(change?.comparison);
  const detail = change ? [spike ? networkSpikeDetail(change) : launch ? "Uygulama açılışı" : differences,
    liveTime.format(new Date(change.observed_at ?? change.received_at))].filter(Boolean).join(" · ")
    : "Henüz canlı uyarı yok.";
  updateLiveLabel(byId("live-notice-title"), title);
  updateLiveLabel(byId("live-notice-detail"), detail);
}

function hideAppLaunchToast() {
  toastAppId = null;
  toastEvent = null;
  const toast = byId("app-launch-toast");
  toast.hidden = true;
  delete toast.dataset.level;
  byId("app-launch-icon").replaceChildren();
  byId("app-launch-title").textContent = "";
  byId("app-launch-time").textContent = "";
  byId("app-launch-open").textContent = "Açılış kaydını göster";
}

function showNewAppLaunches(events) {
  if (!liveSignature) return;
  const previousIds = new Set(recentLiveEvents.map(event => event.id));
  const spikes = events.filter(event => event.kind === "network_spike" && !previousIds.has(event.id));
  if (spikes.length) {
    const latest = spikes[0];
    toastAppId = null;
    toastEvent = latest;
    const toast = byId("app-launch-toast");
    toast.dataset.level = "review";
    toast.hidden = false;
    byId("app-launch-icon").replaceChildren(element("span", latest.direction === "upload" ? "↑" : "↓", "watched-app-icon"));
    byId("app-launch-title").textContent = `İncele · ${networkSpikeTitle(latest)}`;
    byId("app-launch-time").textContent = [
      networkSpikeDetail(latest),
      liveTime.format(new Date(latest.observed_at ?? latest.received_at)),
    ].join(" · ");
    byId("app-launch-open").textContent = "İncelemeyi aç";
    return;
  }
  const launches = events.filter(event => event.kind === "app_launch" && !previousIds.has(event.id));
  if (!launches.length) return;
  const latest = launches[0];
  toastEvent = null;
  toastAppId = latest.bundle_id;
  const app = watchedApps.find(item => item.bundle_id === toastAppId);
  const toast = byId("app-launch-toast");
  toast.dataset.level = "normal";
  byId("app-launch-icon").replaceChildren(appIcon(latest.app_name, app?.icon_png, latest.bundle_id));
  toast.hidden = false;
  byId("app-launch-title").textContent = `Normal · ${latest.app_name} açıldı`;
  byId("app-launch-time").textContent = [
    liveTime.format(new Date(latest.observed_at ?? latest.received_at)),
    launches.length > 1 && `${launches.length} yeni açılış kaydı`,
  ].filter(Boolean).join(" · ");
  byId("app-launch-open").textContent = "Açılış kaydını göster";
}

function liveFileKey(change) {
  if (change.kind === "app_launch" || change.kind === "network_spike") return null;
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
  renderLiveWorkspace();
}

function appIcon(name, png, bundleId) {
  const iconFallback = () => element("span", Array.from(name)[0]?.toLocaleUpperCase("tr-TR") ?? "?", "watched-app-icon");
  const local = localAppIcons.has(bundleId) ? `/static/downloads/app-icons/${bundleId}.png` : null;
  if (!png && !local) return iconFallback();
  const icon = element("img", undefined, "native-app-icon");
  icon.alt = "";
  let triedLocal = !png;
  icon.addEventListener("error", () => {
    if (local && !triedLocal) {
      triedLocal = true;
      icon.src = local;
    } else {
      icon.replaceWith(iconFallback());
    }
  });
  icon.src = png ? `data:image/png;base64,${png}` : local;
  return icon;
}

function renderDesktopIcons(container, items, activeId, onSelect) {
  const scrollTop = container.scrollTop;
  const scrollLeft = container.scrollLeft;
  const focused = container.contains(document.activeElement) ? document.activeElement.dataset.itemKey : null;
  container.replaceChildren(...items.map(item => {
    const control = button(undefined, () => onSelect(item.id), "watched-file");
    control.dataset.itemKey = item.id ?? "";
    if (item.watching) control.dataset.watching = "true";
    control.setAttribute("aria-pressed", String(activeId === item.id));
    const visual = element("span", undefined, "watched-file-visual");
    visual.setAttribute("aria-hidden", "true");
    const badges = element("span", undefined, "alert-counts");
    appendAlertCounts(badges, item.counts ?? {});
    const fileIcon = item.id === null ? "watched-file-icon folder-icon" : "watched-file-icon";
    visual.append(item.application ? appIcon(item.displayName, item.iconPNG, item.id) : element("span", undefined, fileIcon));
    visual.append(badges);
    const name = element("span", item.displayName, "watched-file-name");
    name.title = item.displayName;
    control.append(visual, name);
    if (item.status) control.append(element("small", item.status, "muted"));
    control.setAttribute("aria-label", [item.displayName, item.status, alertCountsLabel(item.counts ?? {})]
      .filter(Boolean).join(" · "));
    return control;
  }));
  if (focused !== null) {
    [...container.children].find(control => control.dataset.itemKey === focused)?.focus({preventScroll: true});
  }
  container.scrollTop = scrollTop;
  container.scrollLeft = scrollLeft;
}

function renderLiveWorkspace() {
  const scope = byId("view-alerts").dataset.scope ?? "alerts";
  const files = new Map(watchedFiles.map(file => [file.id, {...file, active: true}]));
  const apps = new Map(watchedApps.map(app => [app.bundle_id, {...app, active: true, count: 0}]));
  const countsByFile = new Map();
  const total = {review: 0, normal: 0};
  const fileTotal = {review: 0, normal: 0};
  const appTotal = {normal: 0};
  for (const event of recentLiveEvents) {
    const key = liveFileKey(event);
    const level = liveAlertLevel(event);
    total[level]++;
    if (event.kind === "network_spike") {
      continue;
    }
    if (key === null) {
      const app = apps.get(event.bundle_id) ?? {...event, active: false, count: 0};
      app.count++;
      apps.set(event.bundle_id, app);
      appTotal.normal++;
      continue;
    }
    fileTotal[level]++;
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
  const nameCounts = new Map();
  const nameIndex = new Map();
  for (const {filename} of files.values()) nameCounts.set(filename, (nameCounts.get(filename) ?? 0) + 1);
  const fileOptions = [{id: null, displayName: "Tüm dosyalar", counts: fileTotal}, ...[...files.values()].map(file => {
    const position = (nameIndex.get(file.filename) ?? 0) + 1;
    nameIndex.set(file.filename, position);
    return {...file, displayName: nameCounts.get(file.filename) > 1 ? `${file.filename} (${position})` : file.filename,
      counts: countsByFile.get(file.id), status: file.active ? "" : "Geçmiş"};
  })];
  byId("watched-empty").hidden = Boolean(files.size);
  controls.hidden = !files.size;
  if (scope === "files") renderDesktopIcons(controls, fileOptions, activeLiveFile, id => {
    activeLiveFile = id;
    renderLiveWorkspace();
  });
  if (activeLiveApp && !apps.has(activeLiveApp)) activeLiveApp = null;
  byId("watched-app-count").textContent = watchedApps.length ? `(${watchedApps.length})` : "";
  byId("watched-app-empty").hidden = Boolean(apps.size);
  byId("watched-app-search").hidden = !apps.size;
  const appControls = byId("watched-apps");
  appControls.hidden = !apps.size;
  const search = byId("watched-app-search").value.trim().toLocaleLowerCase("tr-TR");
  const visibleApps = [...apps.values()].filter(app =>
    [app.app_name, app.bundle_id].some(value => value.toLocaleLowerCase("tr-TR").includes(search)));
  byId("watched-app-no-match").hidden = !apps.size || Boolean(visibleApps.length);
  const appOptions = [{id: null, displayName: "Tüm uygulamalar", counts: appTotal}, ...visibleApps.map(app => ({
    id: app.bundle_id, displayName: app.app_name, counts: {normal: app.count},
    application: true, iconPNG: app.icon_png, watching: app.active && liveOnline,
    status: app.active ? (liveOnline ? "İzleniyor" : "Son seçim") : "Geçmiş",
  }))];
  if (scope === "apps") renderDesktopIcons(appControls, appOptions, activeLiveApp, id => {
    activeLiveApp = id;
    renderLiveWorkspace();
  });
  let matching = recentLiveEvents;
  let heading = "Tüm uyarılar";
  let empty = "Henüz uyarı yok.";
  if (scope === "files") {
    matching = matching.filter(event => event.kind !== "app_launch" && event.kind !== "network_spike" && (!activeLiveFile || liveFileKey(event) === activeLiveFile));
    heading = activeLiveFile ? fileOptions.find(file => file.id === activeLiveFile).displayName + " değişiklikleri" : "Dosya değişiklikleri";
    empty = "Henüz dosya değişikliği kaydı yok.";
  } else if (scope === "apps") {
    matching = matching.filter(event => event.kind === "app_launch" && (!activeLiveApp || event.bundle_id === activeLiveApp));
    heading = activeLiveApp ? apps.get(activeLiveApp).app_name + " açılışları" : "Uygulama açılışları";
    empty = "Henüz uygulama açılışı kaydı yok.";
  }
  byId("live-event-heading").textContent = heading;
  byId("live-empty").textContent = empty;
  byId("live-empty").hidden = Boolean(matching.length);
  liveEvents.replaceChildren(...matching.map(change => {
    const entry = element("li", undefined, "live-event");
    const level = liveAlertLevel(change);
    entry.dataset.level = level;
    const details = element("div", undefined, "live-event-details");
    const launch = change.kind === "app_launch";
    const spike = change.kind === "network_spike";
    const name = element("strong", spike ? networkSpikeTitle(change) : launch ? `${change.app_name} açıldı` : change.filename);
    const badge = alertBadge(level === "review" ? "İncele" : "Normal", level);
    if (!readLiveEvents.has(change.id)) badge.setAttribute("aria-label", `${badge.textContent}, okunmamış`);
    name.append(badge);
    const description = spike ? "Ağ trafiği anomalisi" : launch ? "Uygulama açılışı" : "Dosya içeriği değişti";
    const time = liveTime.format(new Date(change.observed_at ?? change.received_at));
    details.append(name, element("p", `${description} · ${time}`, "muted"));
    const label = spike ? networkSpikeDetail(change) : liveChangeSummary(change.comparison);
    if (label) details.append(element("p", label));
    const summary = element("div", undefined, "live-event-summary");
    if (launch) {
      const visual = element("span", undefined, "event-app-icon");
      visual.setAttribute("aria-hidden", "true");
      visual.append(appIcon(change.app_name, apps.get(change.bundle_id)?.icon_png, change.bundle_id));
      summary.append(visual);
    } else if (spike) {
      const visual = element("span", undefined, "event-app-icon");
      visual.setAttribute("aria-hidden", "true");
      visual.append(element("span", change.direction === "upload" ? "↑" : "↓", "watched-app-icon"));
      summary.append(visual);
    }
    summary.append(details);
    entry.append(summary, button("İncelemeyi aç", () => openLiveReview(change), "secondary"));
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
    const route = appInventoryRevision ? `/api/live-evidence?app_inventory=${encodeURIComponent(appInventoryRevision)}` : "/api/live-evidence";
    const feed = await accountRequest(route, {cache: "no-store", signal: poll.signal});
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
    const apps = feed.watched_apps === null ? watchedApps : (feed.watched_apps ?? []);
    appInventoryRevision = feed.app_inventory_revision ?? null;
    const signature = JSON.stringify([files, appInventoryRevision ?? apps, Boolean(feed.online), feed.events.map(event => event.id)]);
    if (signature !== liveSignature) {
      watchedFiles = files;
      watchedApps = apps;
      liveOnline = Boolean(feed.online);
      showNewAppLaunches(feed.events);
      liveSignature = signature;
      recentLiveEvents = feed.events;
      renderLiveWorkspace();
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
byId("app-connection").addEventListener("click", () => byId("open-live").click());
byId("watched-app-search").addEventListener("input", () => {
  byId("watched-apps").scrollTop = 0;
  renderLiveWorkspace();
});
byId("add-live-files").addEventListener("click", () => {
  byId("add-live-files-status").textContent = "Safari sorarsa Mac uygulamasını açmayı onayla. Dosya seçici açılmazsa MITRE-RAG Canlı Kanıt’ı İndirilenler’den açıp tekrar dene.";
});
byId("live-alert-button").addEventListener("click", () => {
  hideAppLaunchToast();
  openView("alerts");
  const heading = byId("live-event-heading");
  heading.focus({preventScroll: true});
  heading.scrollIntoView({block: "nearest"});
});
byId("app-launch-open").addEventListener("click", () => {
  if (toastEvent) {
    const event = toastEvent;
    hideAppLaunchToast();
    openLiveReview(event);
    return;
  }
  activeLiveApp = toastAppId;
  hideAppLaunchToast();
  openView("apps");
  byId("live-event-heading").scrollIntoView({block: "nearest"});
});
byId("app-launch-dismiss").addEventListener("click", () => {
  hideAppLaunchToast();
  byId("live-alert-button").focus({preventScroll: true});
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
