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
let toastLaunchEventId = null;
let toastEvent = null;
let liveTelemetry = null;
let liveTelemetryHistory = [];
let networkSpikesSignature = "";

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
  liveTelemetry = null;
  liveTelemetryHistory = [];
  networkSpikesSignature = "";
  byId("watched-app-search").value = "";
  readLiveEvents = new Set();
  renderLiveWorkspace();
  renderNetworkView();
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
  const level = liveAlertLevel(event);
  const rate = formatNetworkRate(event.rate_bps);
  const dir = event.direction === "upload" ? "yükleme" : "indirme";
  if (level === "normal") return `Yüksek ${dir} trafiği (${rate})`;
  if (level === "app") return `Uygulama ${dir} trafiği (${rate})`;
  return `Şüpheli ${dir} trafiği (${rate})`;
}

function networkSpikeProcesses(event) {
  const procs = event.top_processes;
  if (!procs?.length) return "";
  return "Süreç: " + procs.map(item => {
    const rate = formatNetworkRate(event.direction === "upload" ? item.tx_bps : item.rx_bps);
    const dest = item.endpoints?.length ? ` → ${item.endpoints.slice(0, 2).join(", ")}` : "";
    return `${item.process} (PID ${item.pid}, ${rate}${dest})`;
  }).join(" · ");
}

function networkSpikeDetail(event) {
  const ratio = new Intl.NumberFormat("tr-TR", {maximumFractionDigits: 1}).format(event.ratio);
  return [`Tabanın ${ratio}× katı (taban ${formatNetworkRate(event.baseline_bps)})`,
    event.interface, `${event.duration_seconds} sn`, networkSpikeProcesses(event)].filter(Boolean).join(" · ");
}

function liveAlertLevel(change) {
  if (change.kind === "network_spike") return change.classification?.level ?? "review";
  return change.comparison && liveComparisonDecision(change.comparison) === "İncele" ? "review" : "normal";
}

function liveAlertBadgeText(change) {
  if (change.kind === "network_spike") return change.classification?.badge ?? "İncele";
  return liveAlertLevel(change) === "review" ? "İncele" : "Normal";
}

function alertCountsLabel(counts) {
  return [counts.review && `${counts.review} inceleme uyarısı`, counts.app && `${counts.app} uygulama trafiği`,
    counts.normal && `${counts.normal} normal uyarı`].filter(Boolean).join(", ");
}

function alertBadge(label, level) {
  const badge = element("span", label, "unread-alerts");
  badge.dataset.level = level;
  return badge;
}

function appendAlertCounts(node, counts) {
  for (const level of ["review", "app", "normal"]) {
    const count = counts[level];
    if (count) node.append(alertBadge(count > 99 ? "99+" : String(count), level));
  }
}

function latestUnreadLiveChange() {
  return recentLiveEvents.find(event => !readLiveEvents.has(event.id)) ?? null;
}

function showLatestLiveChange(change) {
  latestChange = change;
  byId("live-notice").hidden = !change;
  byId("live-banner").dataset.level = change ? liveAlertLevel(change) : "empty";
  const decision = change?.comparison ? liveComparisonDecision(change.comparison) : "Dosya değişti";
  const launch = change?.kind === "app_launch";
  const spike = change?.kind === "network_spike";
  const title = spike ? `${liveAlertBadgeText(change)} · ${networkSpikeTitle(change)}`
    : launch ? `Normal · ${change.app_name} açıldı`
    : change ? `${decision} · ${change.filename}` : "Canlı uyarılar";
  const differences = liveChangeSummary(change?.comparison);
  const detail = change ? [spike ? [change.classification?.category, networkSpikeDetail(change)].filter(Boolean).join(" · ")
    : launch ? "Uygulama açılışı" : differences,
    liveTime.format(new Date(change.observed_at ?? change.received_at))].filter(Boolean).join(" · ")
    : recentLiveEvents.length ? "Tüm canlı uyarılar incelendi. Geçmiş için bildirim zilini aç." : "Henüz canlı uyarı yok.";
  updateLiveLabel(byId("live-notice-title"), title);
  updateLiveLabel(byId("live-notice-detail"), detail);
}

function hideAppLaunchToast() {
  toastAppId = null;
  toastLaunchEventId = null;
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
  const spikes = events.filter(event => event.kind === "network_spike" && liveAlertLevel(event) === "review" && !previousIds.has(event.id));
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
      latest.classification?.category,
      networkSpikeDetail(latest),
      liveTime.format(new Date(latest.observed_at ?? latest.received_at)),
    ].filter(Boolean).join(" · ");
    byId("app-launch-open").textContent = "İncelemeyi aç";
    return;
  }
  const launches = events.filter(event => event.kind === "app_launch" && !previousIds.has(event.id));
  if (!launches.length) return;
  const latest = launches[0];
  toastEvent = null;
  toastAppId = latest.bundle_id;
  toastLaunchEventId = latest.id;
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

function markLiveRead(...ids) {
  let changed = false;
  for (const id of ids) {
    if (typeof id === "string" && id && !readLiveEvents.has(id)) {
      readLiveEvents.add(id);
      changed = true;
    }
  }
  if (!changed) return;
  try {
    if (liveAccountId) {
      localStorage.setItem(`mitre-rag.read-alerts.${liveAccountId}`, JSON.stringify([...readLiveEvents].slice(-400)));
    }
  } catch {
    // The read state remains active for this tab.
  }
  renderLiveWorkspace();
  renderNetworkView();
  showLatestLiveChange(latestUnreadLiveChange());
}

function openLiveReview(change) {
  if (!analyzeLiveChange(change, change.comparison)) return;
  markLiveRead(change.id);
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

function formatGiB(bytes) {
  if (bytes == null) return "—";
  return `${new Intl.NumberFormat("tr-TR", {maximumFractionDigits: 1}).format(bytes / 1_073_741_824)} GB`;
}

function formatDiskGB(bytes) {
  if (bytes == null) return "—";
  return `${Math.round(bytes / 1_000_000_000)} GB`;
}

function setTelemetryBar(id, percent) {
  const bar = byId(id);
  const clamped = Number.isFinite(percent) ? Math.min(Math.max(percent, 0), 100) : 0;
  bar.style.width = `${clamped}%`;
  bar.dataset.level = clamped >= 90 ? "high" : clamped >= 75 ? "warn" : "normal";
}

function renderNetworkChart(history, telemetry) {
  const svg = byId("network-chart");
  const ns = "http://www.w3.org/2000/svg";
  const el = (tag, attrs) => {
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  };
  svg.replaceChildren();
  const w = 600;
  const h = 170;
  const padL = 8;
  const padR = 8;
  const padT = 16;
  const padB = 18;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  for (const frac of [0.25, 0.5, 0.75, 1]) {
    const y = padT + plotH * frac;
    svg.append(el("line", {x1: padL, y1: y, x2: w - padR, y2: y, class: "chart-grid"}));
  }

  if (!history.length) {
    const text = el("text", {x: w / 2, y: h / 2, "text-anchor": "middle", class: "chart-empty-label"});
    text.textContent = "Canlı ağ akışı bekleniyor…";
    svg.append(text);
    return;
  }

  const maxData = Math.max(
    1_500_000,
    ...history.map(p => Math.max(p.rx_bps, p.tx_bps, (p.base_rx_bps ?? 0) * 3, (p.base_tx_bps ?? 0) * 3)),
  );
  const scaleY = bps => padT + plotH - (Math.min(bps, maxData) / maxData) * plotH;
  const count = Math.max(history.length - 1, 1);
  const scaleX = idx => history.length === 1 ? padL + plotW : padL + (idx / count) * plotW;

  const rxPts = history.map((p, i) => `${scaleX(i).toFixed(1)},${scaleY(p.rx_bps).toFixed(1)}`).join(" ");
  const txPts = history.map((p, i) => `${scaleX(i).toFixed(1)},${scaleY(p.tx_bps).toFixed(1)}`).join(" ");
  const rxArea = `${padL},${padT + plotH} ${rxPts} ${scaleX(history.length - 1).toFixed(1)},${padT + plotH}`;

  svg.append(el("polygon", {points: rxArea, class: "chart-rx-area"}));

  const thresholdRx = Math.max(1_500_000, (telemetry?.network_baseline_rx_bps ?? 0) * 3);
  const thresholdTx = Math.max(400_000, (telemetry?.network_baseline_tx_bps ?? 0) * 3);
  const yRx = thresholdRx <= maxData ? scaleY(thresholdRx) : null;
  const yTx = thresholdTx <= maxData ? scaleY(thresholdTx) : null;
  if (yRx !== null) {
    svg.append(el("line", {x1: padL, y1: yRx, x2: w - padR, y2: yRx, class: "chart-threshold"}));
    const thLabel = el("text", {x: w - padR - 4, y: Math.max(padT + 10, yRx - 4), "text-anchor": "end", class: "chart-axis-label"});
    thLabel.textContent = `↓ Eşik ${formatNetworkRate(thresholdRx)}`;
    svg.append(thLabel);
  }
  if (yTx !== null) {
    svg.append(el("line", {x1: padL, y1: yTx, x2: w - padR, y2: yTx, class: "chart-threshold chart-threshold-tx"}));
    const tooClose = yRx !== null && Math.abs(yTx - yRx) < 16;
    const txLabelY = tooClose ? Math.min(padT + plotH - 3, yTx + 12) : Math.max(padT + 10, yTx - 4);
    const txLabel = el("text", {x: w - padR - 4, y: txLabelY, "text-anchor": "end", class: "chart-axis-label"});
    txLabel.textContent = `↑ Eşik ${formatNetworkRate(thresholdTx)}`;
    svg.append(txLabel);
  }

  svg.append(el("polyline", {points: rxPts, class: "chart-rx-line"}));
  svg.append(el("polyline", {points: txPts, class: "chart-tx-line"}));

  history.forEach((p, i) => {
    if (!p.spike) return;
    const isUpload = p.spike === "upload";
    const val = isUpload ? p.tx_bps : p.rx_bps;
    const floor = isUpload ? 400_000 : 1_500_000;
    if (val < floor) return;
    svg.append(el("circle", {cx: scaleX(i), cy: scaleY(val), r: 4.5, class: "chart-spike-dot"}));
  });

  const maxLabel = el("text", {x: padL + 4, y: padT + 10, class: "chart-axis-label"});
  maxLabel.textContent = `Üst ölçek: ${formatNetworkRate(maxData)}`;
  svg.append(maxLabel);
}

function renderNetworkView() {
  const spikes = recentLiveEvents.filter(event => event.kind === "network_spike");
  const reviewCount = spikes.filter(event => liveAlertLevel(event) === "review" && !readLiveEvents.has(event.id)).length;
  const badge = byId("network-alert-badge");
  badge.hidden = !reviewCount;
  badge.title = reviewCount ? `${reviewCount} okunmamış incelenmeli ağ uyarısı` : "";
  updateLiveLabel(badge, reviewCount > 99 ? "99+" : reviewCount ? String(reviewCount) : "");

  const t = liveTelemetry;
  const pill = byId("network-spike-pill");
  if (!t) {
    byId("network-status").textContent = liveOnline
      ? "Mac bağlı — canlı ağ ve sistem verisi için Mac ajanının v1.19 sürümünü aç."
      : "Canlı sistem verisi için Mac ajanını (v1.19) bağla.";
    pill.hidden = true;
    byId("network-meta").textContent = "Arayüz bekleniyor…";
    byId("net-rx-now").textContent = "—";
    byId("net-tx-now").textContent = "—";
    byId("net-baseline").textContent = "Taban çizgisi hesaplanıyor…";
    byId("tel-ram-pct").textContent = "—";
    byId("tel-ram-detail").textContent = "Veri bekleniyor…";
    byId("tel-cpu-pct").textContent = "—";
    byId("tel-disk-pct").textContent = "—";
    byId("tel-disk-detail").textContent = "Veri bekleniyor…";
    byId("tel-thermal").textContent = "—";
    byId("tel-uptime").textContent = "Çalışma süresi bekleniyor…";
    setTelemetryBar("tel-ram-bar", 0);
    setTelemetryBar("tel-cpu-bar", 0);
    setTelemetryBar("tel-disk-bar", 0);
  } else {
    const connPrefix = liveOnline ? "Mac bağlı" : "Mac çevrimdışı";
    byId("network-status").textContent = `${connPrefix} · Son ölçüm ${liveTime.format(new Date(t.sampled_at))}`;
    if (liveOnline && t.active_spike_direction) {
      pill.hidden = false;
      pill.textContent = t.active_spike_direction === "upload" ? "Yüksek yükleme tespit edildi" : "Yüksek indirme tespit edildi";
    } else {
      pill.hidden = true;
    }
    byId("network-meta").textContent = `Arayüz: ${t.network_interface} · Son ${liveTelemetryHistory.length} ölçüm`;
    byId("net-rx-now").textContent = formatNetworkRate(t.network_rx_bps);
    byId("net-tx-now").textContent = formatNetworkRate(t.network_tx_bps);
    byId("net-baseline").textContent = `Taban: ↓ ${formatNetworkRate(t.network_baseline_rx_bps)} · ↑ ${formatNetworkRate(t.network_baseline_tx_bps)}`;
    byId("tel-ram-pct").textContent = t.memory_percent != null ? `%${Math.round(t.memory_percent)}` : "—";
    byId("tel-ram-detail").textContent = `${formatGiB(t.memory_used_bytes)} / ${formatGiB(t.memory_total_bytes)}`;
    setTelemetryBar("tel-ram-bar", t.memory_percent ?? 0);
    byId("tel-cpu-pct").textContent = t.cpu_percent != null ? `%${Math.round(t.cpu_percent)}` : "—";
    setTelemetryBar("tel-cpu-bar", t.cpu_percent ?? 0);
    byId("tel-disk-pct").textContent = t.disk_used_percent != null ? `%${Math.round(t.disk_used_percent)}` : "—";
    byId("tel-disk-detail").textContent = t.disk_available_bytes != null && t.disk_total_bytes != null
      ? `${formatDiskGB(t.disk_available_bytes)} boş / ${formatDiskGB(t.disk_total_bytes)}` : "Ölçülemedi";
    setTelemetryBar("tel-disk-bar", t.disk_used_percent ?? 0);
    byId("tel-thermal").textContent = t.thermal_label;
    byId("tel-uptime").textContent = `Çalışma süresi: ${t.uptime_label}`;
  }
  renderNetworkChart(liveTelemetryHistory, t);

  const spikesSignature = JSON.stringify(spikes.map(event => [event.id, event.classification?.rule_id, readLiveEvents.has(event.id)]));
  if (spikesSignature !== networkSpikesSignature) {
    networkSpikesSignature = spikesSignature;
    const list = byId("network-spikes");
    byId("network-spikes-empty").hidden = Boolean(spikes.length);
    list.replaceChildren(...spikes.map(change => {
      const entry = element("li", undefined, "live-event");
      const level = liveAlertLevel(change);
      const badgeLabel = liveAlertBadgeText(change);
      const isRead = readLiveEvents.has(change.id);
      entry.dataset.level = level;
      entry.dataset.read = String(isRead);
      const details = element("div", undefined, "live-event-details");
      const name = element("strong", networkSpikeTitle(change));
      name.append(alertBadge(badgeLabel, level));
      const time = liveTime.format(new Date(change.observed_at ?? change.received_at));
      const category = change.classification
        ? `${change.classification.rule_id} · ${change.classification.category}` : "Ağ trafiği anomalisi";
      const meta = [category, time, isRead && "İncelendi"].filter(Boolean).join(" · ");
      details.append(name, element("p", meta, "muted"), element("p", networkSpikeDetail(change)));
      const summary = element("div", undefined, "live-event-summary");
      const visual = element("span", undefined, "event-app-icon");
      visual.setAttribute("aria-hidden", "true");
      visual.append(element("span", change.direction === "upload" ? "↑" : "↓", "watched-app-icon"));
      summary.append(visual, details);
      entry.append(summary, button("İncelemeyi aç", () => openLiveReview(change), "secondary"));
      return entry;
    }));
  }
}

function renderLiveWorkspace() {
  const scope = byId("view-alerts").dataset.scope ?? "alerts";
  const files = new Map(watchedFiles.map(file => [file.id, {...file, active: true}]));
  const apps = new Map(watchedApps.map(app => [app.bundle_id, {...app, active: true, count: 0}]));
  const countsByFile = new Map();
  const total = {review: 0, app: 0, normal: 0};
  const fileTotal = {review: 0, normal: 0};
  const appTotal = {normal: 0};
  for (const event of recentLiveEvents) {
    const key = liveFileKey(event);
    const level = liveAlertLevel(event);
    const unread = !readLiveEvents.has(event.id);
    if (unread) total[level]++;
    if (event.kind === "network_spike") {
      continue;
    }
    if (key === null) {
      const app = apps.get(event.bundle_id) ?? {...event, active: false, count: 0};
      if (unread) {
        app.count++;
        appTotal.normal++;
      }
      apps.set(event.bundle_id, app);
      continue;
    }
    if (!files.has(key)) files.set(key, {id: key, filename: event.filename, active: false});
    if (unread) {
      fileTotal[level]++;
      const counts = countsByFile.get(key) ?? {review: 0, normal: 0};
      counts[level]++;
      countsByFile.set(key, counts);
    }
  }
  const headerCounts = byId("live-alert-counts");
  headerCounts.replaceChildren();
  appendAlertCounts(headerCounts, total);
  const unreadSummary = alertCountsLabel(total);
  const alertLabel = ["Tüm uyarılar", unreadSummary || "Okunmamış uyarı yok"].join(" · ");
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
  const markAllBtn = byId("live-mark-all-read");
  if (markAllBtn) markAllBtn.hidden = !matching.some(change => !readLiveEvents.has(change.id));
  byId("live-empty").textContent = empty;
  byId("live-empty").hidden = Boolean(matching.length);
  liveEvents.replaceChildren(...matching.map(change => {
    const entry = element("li", undefined, "live-event");
    const level = liveAlertLevel(change);
    const isRead = readLiveEvents.has(change.id);
    entry.dataset.level = level;
    entry.dataset.read = String(isRead);
    const details = element("div", undefined, "live-event-details");
    const launch = change.kind === "app_launch";
    const spike = change.kind === "network_spike";
    const name = element("strong", spike ? networkSpikeTitle(change) : launch ? `${change.app_name} açıldı` : change.filename);
    const badge = alertBadge(liveAlertBadgeText(change), level);
    if (!isRead) badge.setAttribute("aria-label", `${badge.textContent}, okunmamış`);
    name.append(badge);
    const description = spike ? (change.classification ? `${change.classification.rule_id} · ${change.classification.category}` : "Ağ trafiği anomalisi")
      : launch ? "Uygulama açılışı" : "Dosya içeriği değişti";
    const time = liveTime.format(new Date(change.observed_at ?? change.received_at));
    const meta = [description, time, isRead && "İncelendi"].filter(Boolean).join(" · ");
    details.append(name, element("p", meta, "muted"));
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
    liveTelemetry = feed.telemetry ?? null;
    liveTelemetryHistory = feed.telemetry_history ?? [];
    if (signature !== liveSignature) {
      watchedFiles = files;
      watchedApps = apps;
      liveOnline = Boolean(feed.online);
      showNewAppLaunches(feed.events);
      liveSignature = signature;
      recentLiveEvents = feed.events;
      renderLiveWorkspace();
      showLatestLiveChange(latestUnreadLiveChange());
    }
    renderNetworkView();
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
  markLiveRead(...recentLiveEvents.map(event => event.id));
  const heading = byId("live-event-heading");
  heading.focus({preventScroll: true});
  heading.scrollIntoView({block: "nearest"});
});
document.querySelector('[data-view="network"]')?.addEventListener("click", () => {
  markLiveRead(...recentLiveEvents.filter(event => event.kind === "network_spike").map(event => event.id));
});
document.querySelector('[data-view="files"]')?.addEventListener("click", () => {
  markLiveRead(...recentLiveEvents.filter(event => event.kind !== "app_launch" && event.kind !== "network_spike").map(event => event.id));
});
document.querySelector('[data-view="apps"]')?.addEventListener("click", () => {
  markLiveRead(...recentLiveEvents.filter(event => event.kind === "app_launch").map(event => event.id));
});
byId("app-launch-open").addEventListener("click", () => {
  if (toastEvent) {
    const event = toastEvent;
    hideAppLaunchToast();
    openLiveReview(event);
    return;
  }
  const launchId = toastLaunchEventId;
  activeLiveApp = toastAppId;
  hideAppLaunchToast();
  if (launchId) markLiveRead(launchId);
  openView("apps");
  byId("live-event-heading").scrollIntoView({block: "nearest"});
});
byId("live-mark-all-read")?.addEventListener("click", () => {
  const scope = byId("view-alerts").dataset.scope ?? "alerts";
  let targets = recentLiveEvents;
  if (scope === "files") {
    targets = targets.filter(event => event.kind !== "app_launch" && event.kind !== "network_spike" && (!activeLiveFile || liveFileKey(event) === activeLiveFile));
  } else if (scope === "apps") {
    targets = targets.filter(event => event.kind === "app_launch" && (!activeLiveApp || event.bundle_id === activeLiveApp));
  }
  markLiveRead(...targets.map(event => event.id));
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
