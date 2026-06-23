const API_BASE_DEFAULT = "https://frostbyte-two.vercel.app";
const FEED_REFRESH_MINUTES = 5;
const lastScanAt = {};
const MIN_SCAN_INTERVAL_MS = 12000;

async function getApiBase() {
  return new Promise((resolve) => {
    chrome.storage.sync.get(["apiBase"], (data) => {
      resolve(data.apiBase || API_BASE_DEFAULT);
    });
  });
}

async function scanPage(payload) {
  const base = await getApiBase();
  const response = await fetch(`${base}/scan-page`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    throw new Error("Scan failed");
  }
  return response.json();
}

async function pollScan(scanId) {
  try {
    const base = await getApiBase();
    const response = await fetch(`${base}/scan/${scanId}`);
    if (!response.ok) return null;
    return response.json();
  } catch (error) {
    return null;
  }
}

async function scanUrl(payload) {
  const base = await getApiBase();
  const response = await fetch(`${base}/scan-url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    throw new Error("Scan failed");
  }
  return response.json();
}

function riskRank(result) {
  const levelRank = { Low: 1, Medium: 2, High: 3 };
  return (levelRank[result?.risk_level] || 0) * 1000 + (result?.scam_probability || 0);
}

function storeScanForTab(tabId, result) {
  chrome.storage.local.get(["latestScanByTab"], (data) => {
    const latestScanByTab = data.latestScanByTab || {};
    const existing = latestScanByTab[tabId];
    if (!existing || riskRank(result) >= riskRank(existing) || result.scan_status === "pending") {
      latestScanByTab[tabId] = result;
      chrome.storage.local.set({ latestScanByTab });
      safeRuntimeMessage({ type: "SCAN_UPDATED", result, tabId });
    }
  });
}

function safeRuntimeMessage(payload) {
  try {
    chrome.runtime.sendMessage(payload, () => {
      const err = chrome.runtime.lastError;
      if (err) {
        // Ignore missing receiver (popup closed)
      }
    });
  } catch (error) {
    // Ignore
  }
}

async function refreshFeeds() {
  try {
    const base = await getApiBase();
    await fetch(`${base}/feeds/refresh`, { method: "POST" });
    const response = await fetch(`${base}/feeds/status`);
    if (response.ok) {
      const status = await response.json();
      chrome.storage.local.set({ feedStatus: status });
    }
  } catch (error) {
    // ignore refresh failures
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("feedRefresh", { periodInMinutes: FEED_REFRESH_MINUTES });
  refreshFeeds();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "feedRefresh") {
    refreshFeeds();
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "LOCAL_SCAN_RESULT") {
    const tabId = sender.tab ? sender.tab.id : "global";
    storeScanForTab(tabId, message.result);
    return;
  }
  if (message.type === "REQUEST_SCAN" || message.type === "FORCE_SCAN") {
    chrome.tabs.get(message.tabId, (tab) => {
      if (!tab || !tab.url) return;
      if (!tab.url.startsWith("http://") && !tab.url.startsWith("https://")) {
        safeRuntimeMessage({
          type: "SCAN_ERROR",
          error: "Unsupported page scheme",
          tabId: message.tabId,
        });
        return;
      }
      const now = Date.now();
      if (
        message.type !== "FORCE_SCAN" &&
        lastScanAt[message.tabId] &&
        now - lastScanAt[message.tabId] < MIN_SCAN_INTERVAL_MS
      ) {
        return;
      }
      lastScanAt[message.tabId] = now;
      chrome.tabs.sendMessage(message.tabId, { type: "REQUEST_SCAN" }, () => {
        const err = chrome.runtime.lastError;
        if (!err) {
          return;
        }
        scanUrl({ url: tab.url })
          .then((result) => {
            storeScanForTab(message.tabId, result);
            if (result.scan_status === "pending") {
              const interval = setInterval(async () => {
                const updated = await pollScan(result.id);
                if (updated) {
                  storeScanForTab(message.tabId, updated);
                  if (updated.scan_status !== "pending") {
                    clearInterval(interval);
                  }
                }
              }, 3500);
            }
          })
          .catch((error) => {
            safeRuntimeMessage({ type: "SCAN_ERROR", error: error.message, tabId: message.tabId });
          });
      });
    });
    return;
  }
  if (message.type === "SCAN_PAGE") {
    scanPage(message.payload)
      .then(async (result) => {
        const tabId = sender.tab ? sender.tab.id : "global";
        storeScanForTab(tabId, result);
        sendResponse({ ok: true, result });
        if (result.scan_status === "pending") {
          const interval = setInterval(async () => {
            const updated = await pollScan(result.id);
            if (updated) {
              storeScanForTab(tabId, updated);
              if (updated.scan_status !== "pending") {
                clearInterval(interval);
              }
            }
          }, 3500);
        }
      })
      .catch((error) => {
        sendResponse({ ok: false, error: error.message });
      });
    return true;
  }
});
