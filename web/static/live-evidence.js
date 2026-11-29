"use strict";

const liveDialog = byId("live-dialog");
const liveEvents = byId("live-events");
const liveTime = new Intl.DateTimeFormat("tr-TR", {dateStyle: "short", timeStyle: "medium"});
let liveAccountId = null;
let latestEventId = null;
let livePollAccount = null;

function clearLiveEvidence() {
  liveAccountId = null;
  latestEventId = null;
  liveEvents.replaceChildren();
  byId("live-code").textContent = "";
  byId("live-error").textContent = "";
  byId("live-notice").hidden = true;
  byId("live-notice").textContent = "";
  if (liveDialog.open) liveDialog.close();
}

function updateLiveLabel(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

async function pollLiveEvidence() {
  const accountId = currentAccount?.id;
  if (!accountId) {
    if (liveAccountId) clearLiveEvidence();
    return;
  }
  if (livePollAccount === accountId) return;
  if (liveAccountId !== accountId) {
    clearLiveEvidence();
    liveAccountId = accountId;
  }
  livePollAccount = accountId;
  try {
    const feed = await accountRequest("/api/live-evidence");
    if (currentAccount?.id !== accountId) return;
    const status = feed.online ? "Mac bağlı" : feed.paired ? "Mac bağlantısı kesildi" : "Mac eşleştirilmedi";
    updateLiveLabel(byId("live-status"), status);
    byId("live-download").hidden = !feed.download_ready;
    byId("live-build-help").hidden = feed.download_ready;
    byId("live-unpair").disabled = !feed.paired;
    if (!feed.code_pending && !byId("live-pair").disabled) byId("live-code").textContent = "";
    byId("live-empty").hidden = Boolean(feed.events.length);
    const latest = feed.events[0];
    if ((latest?.id ?? null) !== latestEventId) {
      latestEventId = latest?.id ?? null;
      liveEvents.replaceChildren(...feed.events.map(change => {
        const entry = element("li", undefined, "live-event");
        const details = element("div");
        details.append(element("strong", change.filename),
          element("p", "Dosya içeriği değişti · " + liveTime.format(new Date(change.received_at)), "muted"));
        entry.append(details, button("Asistana gönder", () => {
          if (analyzeLiveChange(change)) liveDialog.close();
        }, "secondary"));
        return entry;
      }));
      byId("live-notice").hidden = !latest;
      updateLiveLabel(byId("live-notice"), latest ? `Canlı uyarı · ${latest.filename}` : "");
    }
  } catch (error) {
    if (currentAccount?.id === accountId) updateLiveLabel(byId("live-status"), error.message);
  } finally {
    if (livePollAccount === accountId) livePollAccount = null;
  }
}

byId("open-live").addEventListener("click", () => {
  pollLiveEvidence();
  liveDialog.showModal();
});
byId("live-notice").addEventListener("click", () => byId("open-live").click());
byId("close-live").addEventListener("click", () => liveDialog.close());

byId("live-download").addEventListener("click", async event => {
  const control = event.currentTarget;
  const accountId = currentAccount?.id;
  if (!accountId || control.disabled) return;
  control.disabled = true;
  byId("live-error").textContent = "";
  try {
    const response = await fetch("/api/live-evidence/download", {
      credentials: "same-origin",
      cache: "no-store",
      headers: {"X-Workbench-Account": accountId},
    });
    if (!response.ok) {
      const failure = await response.json().catch(() => null);
      throw new Error(failure?.detail || "Mac paketi indirilemedi.");
    }
    const zip = await response.blob();
    if (currentAccount?.id !== accountId) return;
    const url = URL.createObjectURL(zip);
    const link = element("a");
    link.href = url;
    link.download = "MITRE-RAG-Canli-Kanit-Mac.zip";
    liveDialog.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  } catch (error) {
    if (currentAccount?.id === accountId) byId("live-error").textContent = error.message;
  } finally {
    control.disabled = false;
  }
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
