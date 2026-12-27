function formatFeeds(statusMap) {
  if (!statusMap) return "--";
  const entries = Object.entries(statusMap);
  return entries.map(([key, value]) => `${key}: ${value}`).join(" | ");
}

function deriveRiskLevel(result) {
  const probability = result?.scam_probability || 0;
  if (probability >= 75) return "High";
  if (probability >= 45) return "Medium";
  return result?.risk_level || "Low";
}

function updatePopup(result) {
  const statusText =
    result.scan_status === "pending"
      ? "Scanning threat feeds..."
      : result.scan_status === "offline"
      ? "Local protection mode"
      : "Scan complete";

  document.getElementById("status").textContent = statusText;
  const riskEl = document.getElementById("risk-level");
  const displayRisk = deriveRiskLevel(result);
  riskEl.textContent = displayRisk.toUpperCase();
  riskEl.style.color =
    displayRisk === "High" ? "#f87171" : displayRisk === "Medium" ? "#f59e0b" : "#22c55e";

  document.getElementById("probability").textContent = `${result.scam_probability ?? 0}%`;
  document.getElementById("feeds").textContent = formatFeeds(result.threat_intel_status);
  document.getElementById("confidence").textContent = `${Math.round((result.confidence?.confidence ?? 0) * 100)}%`;
  document.getElementById("casefile").textContent = result.threat_casefile?.archetype || "Unknown casefile";
  document.getElementById("next-move").textContent = result.threat_casefile?.next_move_prediction || "--";
  document.getElementById("intervention").textContent = result.impact_forecast?.intervention_message || "--";

  const meter = document.getElementById("meter-fill");
  const pct = Math.min(100, Math.max(0, result.scam_probability || 0));
  meter.style.width = `${pct}%`;

  const reasonsEl = document.getElementById("reasons");
  reasonsEl.replaceChildren();
  const reasonsList = Array.isArray(result.reasons) ? result.reasons : [];
  reasonsList.slice(0, 4).forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = `- ${reason}`;
    reasonsEl.appendChild(li);
  });

  const summary = {
    url: result.url || "",
    risk_level: displayRisk,
    scam_probability: result.scam_probability,
    reasons: reasonsList,
    casefile: result.threat_casefile?.archetype,
    next_move: result.threat_casefile?.next_move_prediction,
    safe_alternative: result.impact_forecast?.safe_alternative,
  };
  window.__latestReport = JSON.stringify(summary, null, 2);
  window.__latestUrl = result.url || "";
}

let currentTabId = null;

function loadCurrentTabScan() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tabId = tabs[0]?.id;
    currentTabId = tabId ?? null;
    if (tabId) {
      chrome.runtime.sendMessage({ type: "FORCE_SCAN", tabId });
    }
    chrome.storage.local.get(["latestScanByTab"], (data) => {
      const latest = data.latestScanByTab || {};
      if (tabId && latest[tabId]) {
        updatePopup(latest[tabId]);
      } else {
        document.getElementById("status").textContent = "Scanning current tab...";
      }
    });
  });
}

loadCurrentTabScan();

document.getElementById("scan-now").addEventListener("click", () => {
  if (!currentTabId) return;
  document.getElementById("status").textContent = "Scanning current tab...";
  chrome.runtime.sendMessage({ type: "FORCE_SCAN", tabId: currentTabId });
});

document.getElementById("copy-report").addEventListener("click", async () => {
  if (window.__latestReport) {
    await navigator.clipboard.writeText(window.__latestReport);
    document.getElementById("status").textContent = "Report copied to clipboard";
  }
});

document.getElementById("report-admin").addEventListener("click", async () => {
  if (!window.__latestReport) return;
  await navigator.clipboard.writeText(window.__latestReport);
  const statusEl = document.getElementById("status");
  if (!window.__latestUrl) {
    statusEl.textContent = "Report copied (no URL to submit)";
    return;
  }
  const data = await new Promise((resolve) =>
    chrome.storage.sync.get(["apiBase", "apiKey"], (items) => resolve(items || {}))
  );
  const base = data.apiBase || "https://frostbyte-two.vercel.app";
  try {
    const response = await fetch(`${base}/report`, {
      method: "POST",
      headers: data.apiKey ? { "Content-Type": "application/json", "Authorization": `Bearer ${data.apiKey}` } : { "Content-Type": "application/json" },
      body: JSON.stringify({ url: window.__latestUrl, source: "extension" }),
    });
    // Only claim success when the server actually accepted the report.
    statusEl.textContent = response.ok ? "Report sent to admin" : "Report copied; submit failed";
  } catch (error) {
    statusEl.textContent = "Report copied; submit failed";
  }
});

// Settings init (auto-block / theme / API key) — runs once on popup load.
chrome.storage.sync.get(["autoBlock", "theme", "apiKey", "apiBase"], (data) => {
  const autoBlockEl = document.getElementById("auto-block");
  const themeEl = document.getElementById("theme-toggle");
  const apiKeyEl = document.getElementById("api-key-input");
  const apiBaseEl = document.getElementById("api-base-input");
  if (autoBlockEl) autoBlockEl.checked = Boolean(data && data.autoBlock);
  const isDark = !data || data.theme !== "light";
  if (themeEl) themeEl.checked = isDark;
  document.body.classList.toggle("light", !isDark);
  if (apiKeyEl && data && data.apiKey) apiKeyEl.value = data.apiKey;
  if (apiBaseEl && data && data.apiBase) apiBaseEl.value = data.apiBase;
  if (themeEl) themeEl.addEventListener("change", () => {
    const dark = themeEl.checked;
    chrome.storage.sync.set({ theme: dark ? "dark" : "light" });
    document.body.classList.toggle("light", !dark);
  });
  if (apiKeyEl) apiKeyEl.addEventListener("change", () => {
    chrome.storage.sync.set({ apiKey: apiKeyEl.value.trim() });
  });
  if (apiBaseEl) apiBaseEl.addEventListener("change", () => {
    chrome.storage.sync.set({ apiBase: apiBaseEl.value.trim().replace(/\/+$/, "") });
  });
});

document.getElementById("auto-block").addEventListener("change", (event) => {
  chrome.storage.sync.set({ autoBlock: event.target.checked });
});



chrome.runtime.onMessage.addListener((message) => {
  if (message.type === "SCAN_UPDATED") {
    if (message.tabId && message.tabId === currentTabId) {
      updatePopup(message.result);
    }
  }
  if (message.type === "SCAN_ERROR" && (!message.tabId || !currentTabId || message.tabId === currentTabId)) {
    document.getElementById("status").textContent = `Scan error: ${message.error}`;
  }
});

chrome.storage.local.get(["feedStatus"], (data) => {
  if (data.feedStatus && data.feedStatus.openphish_last_updated) {
    const ts = data.feedStatus.openphish_last_updated * 1000;
    const agoMinutes = Math.max(0, Math.floor((Date.now() - ts) / 60000));
    document.getElementById("feed-updated").textContent = `${agoMinutes}m ago`;
    const now = Date.now() / 1000;
    if ((data.feedStatus.openphish_backoff_until || 0) > now || (data.feedStatus.phishtank_backoff_until || 0) > now) {
      document.getElementById("status").textContent = "Feed rate-limited. Retrying soon.";
    }
  } else if (data.feedStatus && data.feedStatus.feeds_disabled) {
    document.getElementById("feed-updated").textContent = "--";
    document.getElementById("status").textContent = "Community feeds disabled.";
  }
});
