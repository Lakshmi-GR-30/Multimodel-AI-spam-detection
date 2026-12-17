const DEFAULT_API_ENDPOINT = "http://localhost:8000/api/v1/analyze";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "scamguard-scan-selection",
      title: "Scan text with ScamGuard AI",
      contexts: ["selection"],
    });
    chrome.contextMenus.create({
      id: "scamguard-scan-link",
      title: "Scan link with ScamGuard AI",
      contexts: ["link"],
    });
  });
});

function getBadgeStyle(tier) {
  if (tier === "High Risk") {
    return { text: "HIGH", color: "#dc2626" };
  }
  if (tier === "Suspicious") {
    return { text: "WARN", color: "#d97706" };
  }
  return { text: "SAFE", color: "#059669" };
}

async function runQuickScan({ text = null, url = null }) {
  const formData = new FormData();
  if (text) formData.append("text", text);
  if (url) formData.append("url", url);

  await chrome.storage.local.set({
    lastScanState: {
      status: "loading",
      targetLabel: url || (text ? text.slice(0, 80) : ""),
      timestamp: Date.now(),
    },
  });

  try {
    const stored = await chrome.storage.local.get(["apiBaseUrl"]);
    const base = (stored.apiBaseUrl || "http://localhost:8000").replace(/\/+$/, "");
    const response = await fetch(`${base}/api/v1/analyze`, {
      method: "POST",
      body: formData,
    });

    if (!response.ok) {
      const errBody = await response.json().catch(() => ({}));
      throw new Error(errBody.detail || `Backend returned ${response.status}`);
    }

    const report = await response.json();
    const badge = getBadgeStyle(report.risk_tier);
    await chrome.action.setBadgeText({ text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ color: badge.color });

    await chrome.storage.local.set({
      lastScanState: {
        status: "done",
        targetLabel: url || (text ? text.slice(0, 80) : ""),
        report,
        timestamp: Date.now(),
      },
    });
  } catch (err) {
    await chrome.action.setBadgeText({ text: "ERR" });
    await chrome.action.setBadgeBackgroundColor({ color: "#64748b" });
    await chrome.storage.local.set({
      lastScanState: {
        status: "error",
        targetLabel: url || (text ? text.slice(0, 80) : ""),
        error: err.message || "Could not connect to ScamGuard AI backend.",
        timestamp: Date.now(),
      },
    });
  }
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId === "scamguard-scan-selection" && info.selectionText) {
    await runQuickScan({ text: info.selectionText.trim() });
    if (chrome.action && typeof chrome.action.openPopup === "function") {
      chrome.action.openPopup().catch(() => {});
    }
  } else if (info.menuItemId === "scamguard-scan-link" && info.linkUrl) {
    await runQuickScan({ url: info.linkUrl.trim() });
    if (chrome.action && typeof chrome.action.openPopup === "function") {
      chrome.action.openPopup().catch(() => {});
    }
  }
});
