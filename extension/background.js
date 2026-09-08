const API_BASE_DEFAULT = "https://frostbyte-two.vercel.app";
const FEED_REFRESH_MINUTES = 5;
const MIN_SCAN_INTERVAL_MS = 12000;
const POLL_ALARM_PREFIX = "poll-scan-";
const POLL_INTERVAL_MINUTES = 0.1;

async function getApiBase() {
  return new Promise((resolve) => {
    chrome.storage.sync.get(["apiBase"], (data) => {
      resolve(data.apiBase || API_BASE_DEFAULT);
    });
  });
}

async function fetchWithRetry(url, options = {}, retries = 3, backoff = 1000) {
  for (let i = 0; i < retries; i++) {
    try {
      const response = await fetch(url, options);
      if (response.status < 500) return response;
    } catch (error) {
      if (i === retries - 1) throw error;
    }
    await new Promise(r => setTimeout(r, Math.min(backoff * Math.pow(2, i), 10000)));
  }
  throw new Error("Max retries exceeded");
}

async function scanPage(payload) {
  const base = await getApiBase();
  const response = await fetchWithRetry(`${base}/scan-page`, {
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
    const response = await fetchWithRetry(`${base}/scan/${scanId}`);
    if (!response.ok) return null;
    return response.json();
  } catch (error) {
    return null;
  }
}

async function scanUrl(payload) {
  const base = await getApiBase();
  const response = await fetchWithRetry(`${base}/scan-url`, {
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
    await fetchWithRetry(`${base}/feeds/refresh`, { method: "POST" });
    const response = await fetchWithRetry(`${base}/feeds/status`);
    if (response.ok) {
      const status = await response.json();
      chrome.storage.local.set({ feedStatus: status });
    }
  } catch (error) {
    // ignore refresh failures
  }
}

async function checkScanThrottle(tabId) {
  return new Promise((resolve) => {
    chrome.storage.local.get(["lastScanAt"], (data) => {
      const lastScanAt = data.lastScanAt || {};
      const now = Date.now();
      if (lastScanAt[tabId] && now - lastScanAt[tabId] < MIN_SCAN_INTERVAL_MS) {
        resolve(true);
      } else {
        lastScanAt[tabId] = now;
        chrome.storage.local.set({ lastScanAt });
        resolve(false);
      }
    });
  });
}

function startPolling(scanId, tabId) {
  const alarmName = `${POLL_ALARM_PREFIX}${scanId}`;
  chrome.alarms.create(alarmName, {
    delayInMinutes: POLL_INTERVAL_MINUTES,
    periodInMinutes: POLL_INTERVAL_MINUTES,
  });

  const listener = async (alarm) => {
    if (alarm.name !== alarmName) return;
    const updated = await pollScan(scanId);
    if (updated) {
      storeScanForTab(tabId, updated);
      if (updated.scan_status !== "pending") {
        chrome.alarms.clear(alarmName);
        chrome.alarms.onAlarm.removeListener(listener);
      }
    }
  };
  chrome.alarms.onAlarm.addListener(listener);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("feedRefresh", { periodInMinutes: FEED_REFRESH_MINUTES });
  refreshFeeds();

  chrome.contextMenus.create({
    id: "cybershield-scan",
    title: "Scan this page with CyberShield",
    contexts: ["page", "link"],
  });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "feedRefresh") {
    refreshFeeds();
  }
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "cybershield-scan" && tab?.id) {
    scanTab(tab.id, tab.url, "FORCE_SCAN");
  }
});

async function scanTab(tabId, url, messageType) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    safeRuntimeMessage({
      type: "SCAN_ERROR",
      error: "Unsupported page scheme",
      tabId,
    });
    return;
  }

  const throttled = await checkScanThrottle(tabId);
  if (throttled && messageType !== "FORCE_SCAN") return;

  chrome.tabs.sendMessage(tabId, { type: "REQUEST_SCAN" }, () => {
    const err = chrome.runtime.lastError;
    if (!err) {
      return;
    }
    scanUrl({ url })
      .then((result) => {
        storeScanForTab(tabId, result);
        if (result.scan_status === "pending") {
          startPolling(result.id, tabId);
        }
      })
      .catch((error) => {
        safeRuntimeMessage({ type: "SCAN_ERROR", error: error.message, tabId });
      });
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "LOCAL_SCAN_RESULT") {
    const tabId = sender.tab ? sender.tab.id : "global";
    storeScanForTab(tabId, message.result);
    return;
  }
  if (message.type === "REQUEST_SCAN" || message.type === "FORCE_SCAN") {
    chrome.tabs.get(message.tabId, (tab) => {
      if (!tab || !tab.url) return;
      scanTab(message.tabId, tab.url, message.type);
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
          startPolling(result.id, tabId);
        }
      })
      .catch((error) => {
        sendResponse({ ok: false, error: error.message });
      });
    return true;
  }
});
