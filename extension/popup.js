const API_BASE = "http://localhost:8000";

const modeUrlBtn = document.getElementById("mode-url");
const modeTextBtn = document.getElementById("mode-text");
const urlGroup = document.getElementById("url-group");
const textGroup = document.getElementById("text-group");
const urlInput = document.getElementById("url-input");
const textInput = document.getElementById("text-input");
const scanBtn = document.getElementById("scan-btn");
const statusMsg = document.getElementById("status-msg");
const resultCard = document.getElementById("result-card");
const scoreVal = document.getElementById("score-val");
const tierBadge = document.getElementById("tier-badge");
const categoryLabel = document.getElementById("category-label");
const flagsList = document.getElementById("flags-list");
const apiPill = document.getElementById("api-pill");

let activeMode = "url";

function setMode(mode) {
  activeMode = mode;
  if (mode === "url") {
    modeUrlBtn.classList.add("active");
    modeTextBtn.classList.remove("active");
    urlGroup.classList.remove("hidden");
    textGroup.classList.add("hidden");
  } else {
    modeTextBtn.classList.add("active");
    modeUrlBtn.classList.remove("active");
    textGroup.classList.remove("hidden");
    urlGroup.classList.add("hidden");
  }
}

function showError(msg) {
  statusMsg.textContent = msg;
  statusMsg.classList.remove("hidden");
}

function clearError() {
  statusMsg.textContent = "";
  statusMsg.classList.add("hidden");
}

function renderReport(report) {
  resultCard.classList.remove("hidden");
  scoreVal.textContent = String(report.overall_score);

  tierBadge.classList.remove("tier-low", "tier-suspicious", "tier-high");
  if (report.risk_tier === "High Risk") {
    tierBadge.classList.add("tier-high");
    scoreVal.style.color = "#dc2626";
  } else if (report.risk_tier === "Suspicious") {
    tierBadge.classList.add("tier-suspicious");
    scoreVal.style.color = "#d97706";
  } else {
    tierBadge.classList.add("tier-low");
    scoreVal.style.color = "#059669";
  }

  tierBadge.textContent = report.risk_tier;
  categoryLabel.textContent = report.scam_category || "";

  flagsList.innerHTML = "";
  const topFlags = (report.red_flags || []).slice(0, 3);
  if (topFlags.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No suspicious red flags detected.";
    flagsList.appendChild(li);
  } else {
    topFlags.forEach((flag) => {
      const li = document.createElement("li");
      li.textContent = flag;
      flagsList.appendChild(li);
    });
  }
}

async function runScan() {
  clearError();
  const formData = new FormData();

  if (activeMode === "url") {
    const val = urlInput.value.trim();
    if (!val) {
      showError("Please enter a URL to scan.");
      return;
    }
    formData.append("url", val);
  } else {
    const val = textInput.value.trim();
    if (!val) {
      showError("Please paste suspicious text to scan.");
      return;
    }
    formData.append("text", val);
  }

  scanBtn.disabled = true;
  scanBtn.textContent = "Analyzing...";

  try {
    const resp = await fetch(`${API_BASE}/api/v1/analyze`, {
      method: "POST",
      body: formData,
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({}));
      throw new Error(errBody.detail || `Request failed (${resp.status})`);
    }
    const report = await resp.json();
    renderReport(report);
  } catch (err) {
    showError(err.message || "Could not connect to ScamGuard AI at localhost:8000.");
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan with ScamGuard AI";
  }
}

modeUrlBtn.addEventListener("click", () => setMode("url"));
modeTextBtn.addEventListener("click", () => setMode("text"));
scanBtn.addEventListener("click", runScan);

document.addEventListener("DOMContentLoaded", async () => {
  // Check local API health
  fetch(`${API_BASE}/api/v1/health`)
    .then((r) => (r.ok ? r.json() : Promise.reject()))
    .then(() => {
      apiPill.textContent = "API Online";
      apiPill.style.background = "#d1fae5";
      apiPill.style.color = "#065f46";
    })
    .catch(() => {
      apiPill.textContent = "API Offline";
      apiPill.style.background = "#fee2e2";
      apiPill.style.color = "#991b1b";
    });

  // Pre-fill active tab URL
  if (chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabUrl = tabs?.[0]?.url || "";
      if (tabUrl.startsWith("http://") || tabUrl.startsWith("https://")) {
        urlInput.value = tabUrl;
      }
    });
  }

  // Hydrate recent context-menu scan if within the last 2 minutes
  if (chrome.storage && chrome.storage.local) {
    const stored = await chrome.storage.local.get(["lastScanState"]);
    const state = stored.lastScanState;
    if (state && Date.now() - state.timestamp < 120000) {
      if (state.status === "done" && state.report) {
        renderReport(state.report);
      } else if (state.status === "error" && state.error) {
        showError(state.error);
      }
    }
  }
});
