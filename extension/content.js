const MAX_CONTENT_CHARS = 2200;
const MAX_HIGHLIGHTS = 36;
const SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".live", ".icu"];
const SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "update", "claim", "wallet", "seed"];

const URGENCY = ["act now", "urgent", "immediately", "verify immediately", "account suspended", "limited time"];
const REWARD = ["you won", "free money", "lottery", "reward", "claim your prize"];
const AUTHORITY = ["your bank", "government notice", "irs", "security team", "support desk"];
const FINANCIAL = ["send payment", "transfer funds", "wire", "gift card", "bank transfer"];
const CRYPTO = ["crypto wallet", "seed phrase", "airdrop", "wallet", "bitcoin", "eth"];

function termBoundaryHit(text, phrase) {
  // Like the server matcher: a phrase glued into a longer word must not
  // count ("eth" in "together", "otp" in "hotpot", "call now" in
  // "recall now"). Short terms also require a clean right edge.
  let idx = text.indexOf(phrase);
  while (idx !== -1) {
    const beforeOk = idx === 0 || !/[a-z0-9]/i.test(text[idx - 1]);
    const endIdx = idx + phrase.length;
    const afterOk = phrase.length > 4 || endIdx >= text.length || !/[a-z0-9]/i.test(text[endIdx]);
    if (beforeOk && afterOk) return true;
    idx = text.indexOf(phrase, idx + 1);
  }
  return false;
}

let bypassSubmitGuard = false;
let currentRiskLevel = "Low";
let latestResult = null;

function collectBehaviorSignals() {
  const forms = Array.from(document.querySelectorAll("form"));
  const passwordInputs = Array.from(document.querySelectorAll('input[type="password"]'));
  const emailInputs = Array.from(document.querySelectorAll('input[type="email"], input[name*="email" i]'));
  const otpInputs = Array.from(
    document.querySelectorAll('input[name*="otp" i], input[name*="code" i], input[id*="otp" i], input[id*="code" i], input[autocomplete="one-time-code"]')
  );
  const hiddenInputs = Array.from(document.querySelectorAll('input[type="hidden"]'));
  const walletPatterns = /(0x[a-fA-F0-9]{40})|([13][a-km-zA-HJ-NP-Z1-9]{25,34})|(bc1[ac-hj-np-z02-9]{25,60})/g;
  const hasWallet = walletPatterns.test(document.body ? document.body.innerText : "");
  const popups = Array.from(document.querySelectorAll('[role="dialog"], .modal, .popup, .overlay'));
  const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
  const pageText = document.body ? document.body.innerText.toLowerCase() : "";
  const bankSignals = ["your bank", "account suspended", "security team", "verify immediately", "one-time code", "priority verification"];
  const bankSignalHits = bankSignals.filter((phrase) => pageText.includes(phrase));

  let behaviorScore = 0;
  const reasons = [];
  if (passwordInputs.length > 0) {
    behaviorScore += 18;
    reasons.push("Login form detected on page");
  }
  if (hiddenInputs.length > 5) {
    behaviorScore += 12;
    reasons.push("Hidden inputs detected (possible credential harvesting)");
  }
  if (emailInputs.length > 0 && passwordInputs.length === 0) {
    behaviorScore += 8;
    reasons.push("Email collection form detected");
  }
  if (emailInputs.length > 0 && passwordInputs.length > 0) {
    behaviorScore += 10;
    reasons.push("Credential handoff flow detected");
  }
  if (otpInputs.length > 0 || pageText.includes("one-time code") || termBoundaryHit(pageText, "otp")) {
    behaviorScore += 18;
    reasons.push("OTP or one-time code collection detected");
  }
  if (popups.length > 0) {
    behaviorScore += 6;
    reasons.push("Popup or overlay UI detected");
  }
  if (metaRefresh) {
    behaviorScore += 10;
    reasons.push("Meta refresh redirect detected");
  }
  if (hasWallet) {
    behaviorScore += 12;
    reasons.push("Crypto wallet address detected on page");
  }
  if (bankSignalHits.length >= 2) {
    behaviorScore += 14;
    reasons.push("High-pressure bank impersonation language detected");
  }
  if (forms.length > 0 && passwordInputs.length > 0 && (otpInputs.length > 0 || pageText.includes("one-time code"))) {
    behaviorScore += 18;
    reasons.push("Credential and OTP capture sequence detected");
  }

  return {
    form_count: forms.length,
    password_fields: passwordInputs.length,
    email_fields: emailInputs.length,
    otp_fields: otpInputs.length,
    hidden_inputs: hiddenInputs.length,
    popup_count: popups.length,
    meta_refresh: Boolean(metaRefresh),
    wallet_detected: hasWallet,
    behavior_score: Math.min(60, behaviorScore),
    behavior_reasons: reasons,
  };
}

function extractPageText() {
  const bodyText = document.body ? document.body.innerText : "";
  return bodyText.replace(/\s+/g, " ").trim().slice(0, MAX_CONTENT_CHARS);
}

function localHeuristicScan(text, url) {
  const normalized = text.toLowerCase();
  const highlights = [];
  let score = 10;

  const addHits = (phrases, weight, reason) => {
    const hits = phrases.filter((p) => termBoundaryHit(normalized, p));
    if (hits.length) {
      score += weight;
      hits.forEach((hit) => {
        if (!highlights.includes(hit)) highlights.push(hit);
      });
      return reason;
    }
    return null;
  };

  const reasons = [];
  [addHits(URGENCY, 18, "Urgent language detected"), addHits(REWARD, 16, "Reward bait language"), addHits(AUTHORITY, 14, "Authority impersonation cues"), addHits(FINANCIAL, 20, "Financial request detected"), addHits(CRYPTO, 20, "Crypto scam indicators")]
    .forEach((reason) => reason && reasons.push(reason));

  const riskLevel = score >= 60 ? "High" : score >= 35 ? "Medium" : "Low";
  const manipulation = {
    fear: normalized.includes("account suspended") ? 35 : 10,
    urgency: URGENCY.some((item) => termBoundaryHit(normalized, item)) ? 70 : 15,
    authority: AUTHORITY.some((item) => normalized.includes(item)) ? 65 : 10,
    greed: REWARD.some((item) => termBoundaryHit(normalized, item)) ? 75 : 10,
    trust: SUSPICIOUS_KEYWORDS.some((item) => normalized.includes(item)) ? 55 : 10,
    confusion: normalized.includes("update") || normalized.includes("support") ? 35 : 10,
    pressure_points: highlights.slice(0, 3).map((hit) => ({
      label: "Signal",
      trigger: hit,
      meaning: "Suspicious language detected during local heuristic analysis.",
    })),
    summary: "Local heuristic manipulation map generated because the backend was unavailable.",
  };

  return {
    id: `local-${Date.now()}`,
    url,
    scam_probability: Math.min(95, score),
    risk_score: Math.min(100, score),
    risk_level: riskLevel,
    reasons: reasons.length ? reasons : ["Offline heuristic scan"],
    highlights: highlights.slice(0, 10),
    scan_status: "offline",
    threat_intel_status: { offline: "used" },
    confidence: { low: 0.2, mid: 0.4, high: 0.6, confidence: 0.55 },
    threat_casefile: {
      archetype: "Offline Suspicion Pattern",
      victim_persona: "General-purpose target",
      operator_tactic: "Rapid persuasion with low-trust indicators",
      attack_stage: "Initial lure",
      next_move_prediction: "The page will likely request a sensitive action or redirect to a spoof surface.",
      possible_outcome: "Credential theft, payment fraud, or wallet compromise.",
      narrative: "A local heuristic scan found suspicious scam-like signals on this page.",
      immediate_actions: ["Do not submit credentials.", "Leave the page and verify independently.", "Avoid clicking any additional links."],
      campaign_signature: highlights.slice(0, 4),
      mutation_risk: Math.min(100, score),
    },
    manipulation_map: manipulation,
    impact_forecast: {
      primary_target: "Credentials or money",
      likely_damage: "Potential account or payment compromise",
      loss_window: "Immediate after interaction",
      intervention_message: "Pause. This page is showing scam-like persuasion patterns.",
      safe_alternative: "Use the official website or verified contact channel instead.",
      escalation_path: ["Lure", "Prompt for action", "Sensitive submission", "Potential compromise"],
    },
  };
}

function ensureCyberStyles() {
  if (document.getElementById("cybershield-styles")) return;
  const style = document.createElement("style");
  style.id = "cybershield-styles";
  style.textContent = `
    .cyber-highlight { background: rgba(248,113,113,0.35); color: #fff; padding: 0 2px; border-radius: 3px; }
    .cyber-link { outline: 2px solid rgba(248,113,113,0.5); border-radius: 4px; }
    .cyber-blocked { pointer-events: none !important; opacity: 0.35 !important; filter: grayscale(0.2); }
    .cyber-submit-guard { box-shadow: 0 0 0 2px rgba(248,113,113,0.4) !important; }
  `;
  document.head.appendChild(style);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

let formObserver = null;
let initialized = false;

function initDynamicFormMonitoring() {
  if (initialized) return;
  if (!("MutationObserver" in window)) return;
  initialized = true;

  formObserver = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      if (mutation.type !== "childList") continue;
      const addedNodes = mutation.addedNodes;
      if (!addedNodes) continue;
      for (const node of addedNodes) {
        if (node.nodeType !== 1) continue;
        if (node.tagName === "FORM") {
          attachSubmitGuardForNode(node);
        }
        const nestedForms = node.querySelectorAll("form");
        nestedForms.forEach((f) => {
          attachSubmitGuardForNode(f);
        });
      }
    }
  });

  formObserver.observe(document.body, { childList: true, subtree: true });
}

function attachSubmitGuardForNode(form) {
  if (form.dataset.cyberGuarded === "true") return;
  form.dataset.cyberGuarded = "true";
  form.classList.add("cyber-submit-guard");
  form.addEventListener(
    "submit",
    (event) => {
      if (bypassSubmitGuard) {
        bypassSubmitGuard = false; // user chose "Proceed Anyway" for this submit
        return;
      }
      const bs = (latestResult && latestResult.behavior_signals) || {};
      const passwordFields = bs.password_fields || 0;
      const hiddenInputs = bs.hidden_inputs || 0;
      const otpFields = bs.otp_fields || 0;
      const hasCredentialSignals = passwordFields > 0 || hiddenInputs > 5 || otpFields > 0;
      const isHighRisk = currentRiskLevel === "High";
      if (hasCredentialSignals && !isHighRisk) {
        event.preventDefault();
        event.stopPropagation();
        showInterventionPanel(latestResult, { force: true, source: "form_submit" });
        return;
      }
      if (currentRiskLevel !== "High") return;
      event.preventDefault();
      event.stopPropagation();
      showInterventionPanel(latestResult, { force: true, source: "form_submit" });
    },
    true,
  );
}

function cleanupDynamicFormMonitoring() {
  if (formObserver) {
    formObserver.disconnect();
    formObserver = null;
  }
  initialized = false;
}


function highlightPage(phrases) {
  if (!phrases || phrases.length === 0 || !document.body) return;
  ensureCyberStyles();

  const nodes = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      if (!node.parentElement) return NodeFilter.FILTER_REJECT;
      const tag = node.parentElement.tagName;
      if (["SCRIPT", "STYLE", "NOSCRIPT"].includes(tag)) return NodeFilter.FILTER_REJECT;
      if (node.parentElement.closest(".cyber-highlight")) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    },
  });

  const regex = new RegExp(`\\b(${phrases.map(escapeRegExp).join("|")})\\b`, "gi");
  while (walker.nextNode() && nodes.length < MAX_HIGHLIGHTS) {
    const text = walker.currentNode.nodeValue;
    if (!text) continue;
    regex.lastIndex = 0;
    if (regex.test(text)) nodes.push(walker.currentNode);
  }
  nodes.forEach((node) => {
    const text = node.nodeValue;
    if (!text) return;
    const span = document.createElement("span");
    const fragment = document.createDocumentFragment();
    let lastIndex = 0;
    let match;
    regex.lastIndex = 0;
    while ((match = regex.exec(text)) !== null) {
      if (match.index > lastIndex) {
        fragment.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const mark = document.createElement("mark");
      mark.className = "cyber-highlight";
      mark.textContent = match[0];
      fragment.appendChild(mark);
      lastIndex = regex.lastIndex;
    }
    if (lastIndex < text.length) {
      fragment.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
    span.appendChild(fragment);
    node.parentNode.replaceChild(span, node);
  });

  Array.from(document.querySelectorAll("a[href]")).forEach((link) => {
    const href = (link.getAttribute("href") || "").toLowerCase();
    if (SUSPICIOUS_KEYWORDS.some((k) => href.includes(k)) || SUSPICIOUS_TLDS.some((tld) => href.endsWith(tld))) {
      link.classList.add("cyber-link");
    }
  });
}

function setInteractiveState(blocked) {
  ensureCyberStyles();
  Array.from(document.querySelectorAll("a[href], button, [role='button'], input[type='submit'], input[type='button']"))
    .filter((el) => !el.closest("#cybershield-intervention, #cybershield-banner"))
    .forEach((el) => {
    if (blocked) {
      el.classList.add("cyber-blocked");
      el.dataset.cyberBlocked = "true";
    } else if (el.dataset.cyberBlocked === "true") {
      el.classList.remove("cyber-blocked");
      el.removeAttribute("data-cyber-blocked");
    }
  });
}

function attachSubmitGuard(result) {
  const forms = Array.from(document.querySelectorAll("form"));
  forms.forEach((form) => {
    if (form.dataset.cyberGuarded === "true") return;
    form.dataset.cyberGuarded = "true";
    form.classList.add("cyber-submit-guard");
    form.addEventListener(
      "submit",
      (event) => {
        if (bypassSubmitGuard) {
          bypassSubmitGuard = false; // user chose "Proceed Anyway" for this submit
          return;
        }
        const bs = (latestResult && latestResult.behavior_signals) || {};
        const passwordFields = bs.password_fields || 0;
        const hiddenInputs = bs.hidden_inputs || 0;
        const otpFields = bs.otp_fields || 0;
        const hasCredentialSignals = passwordFields > 0 || hiddenInputs > 5 || otpFields > 0;
        const isHighRisk = currentRiskLevel === "High";
        if (hasCredentialSignals && !isHighRisk) {
          // Block if credential signals present even at Medium risk
          event.preventDefault();
          event.stopPropagation();
          showInterventionPanel(latestResult, { force: true, source: "form_submit" });
          return;
        }
        if (currentRiskLevel !== "High") return;
        event.preventDefault();
        event.stopPropagation();
        showInterventionPanel(latestResult, { force: true, source: "form_submit" });
      },
      true,
    );
  });
}

function showInterventionPanel(result, options = {}) {
  if (!result) return;
  const overlayId = "cybershield-intervention";
  const existing = document.getElementById(overlayId);
  if (existing) existing.remove();

  const overlay = document.createElement("div");
  overlay.id = overlayId;
  overlay.style.position = "fixed";
  overlay.style.inset = "0";
  overlay.style.zIndex = "999999";
  overlay.style.background = "rgba(2, 6, 23, 0.84)";
  overlay.style.backdropFilter = "blur(8px)";
  overlay.style.display = "flex";
  overlay.style.alignItems = "center";
  overlay.style.justifyContent = "center";
  overlay.style.padding = "20px";

  function safeText(value) {
    return document.createTextNode(value || "");
  }

  const panel = document.createElement("div");
  panel.style.width = "min(760px,100%)";
  panel.style.borderRadius = "28px";
  panel.style.border = "1px solid rgba(51,65,85,1)";
  panel.style.background = "linear-gradient(180deg,#0f172a 0%,#020617 100%)";
  panel.style.color = "white";
  panel.style.boxShadow = "0 20px 60px rgba(0,0,0,0.45)";
  panel.style.overflow = "hidden";

  const header = document.createElement("div");
  header.style.padding = "20px 22px";
  header.style.borderBottom = "1px solid rgba(51,65,85,1)";
  header.style.background = "radial-gradient(circle at top right, rgba(34,211,238,0.15), transparent 35%), radial-gradient(circle at top left, rgba(244,63,94,0.18), transparent 30%)";

  const badge = document.createElement("div");
  badge.style.fontSize = "11px";
  badge.style.letterSpacing = "0.26em";
  badge.style.textTransform = "uppercase";
  badge.style.color = "#22d3ee";
  badge.textContent = "CyberShield Intervention";
  header.appendChild(badge);

  const archEl = document.createElement("div");
  archEl.style.marginTop = "10px";
  archEl.style.fontSize = "28px";
  archEl.style.fontWeight = "700";
  archEl.textContent = result.threat_casefile?.archetype || "Suspicious Scam Pattern";
  header.appendChild(archEl);

  const msgEl = document.createElement("div");
  msgEl.style.marginTop = "8px";
  msgEl.style.fontSize = "14px";
  msgEl.style.color = "#cbd5e1";
  msgEl.textContent = result.impact_forecast?.intervention_message || "Pause before proceeding. This page shows scam indicators.";
  header.appendChild(msgEl);
  panel.appendChild(header);

  const body = document.createElement("div");
  body.style.padding = "22px";
  body.style.display = "grid";
  body.style.gridTemplateColumns = "1.1fr 0.9fr";
  body.style.gap = "18px";

  const leftCol = document.createElement("div");

  const dangerBox = document.createElement("div");
  dangerBox.style.padding = "16px";
  dangerBox.style.borderRadius = "20px";
  dangerBox.style.border = "1px solid rgba(51,65,85,1)";
  dangerBox.style.background = "#0b1120";

  const dangerLabel = document.createElement("div");
  dangerLabel.style.fontSize = "11px";
  dangerLabel.style.textTransform = "uppercase";
  dangerLabel.style.letterSpacing = "0.18em";
  dangerLabel.style.color = "#94a3b8";
  dangerLabel.textContent = "Why this is dangerous";
  dangerBox.appendChild(dangerLabel);

  const nextMoveEl = document.createElement("div");
  nextMoveEl.style.marginTop = "10px";
  nextMoveEl.style.fontSize = "14px";
  nextMoveEl.style.color = "#e2e8f0";
  nextMoveEl.textContent = result.threat_casefile?.next_move_prediction || "The flow is likely steering toward a sensitive action.";
  dangerBox.appendChild(nextMoveEl);

  const damageEl = document.createElement("div");
  damageEl.style.marginTop = "14px";
  damageEl.style.fontSize = "12px";
  damageEl.style.color = "#94a3b8";
  damageEl.textContent = "Likely damage: " + (result.impact_forecast?.likely_damage || "Unknown");
  dangerBox.appendChild(damageEl);

  const lossEl = document.createElement("div");
  lossEl.style.marginTop = "6px";
  lossEl.style.fontSize = "12px";
  lossEl.style.color = "#94a3b8";
  lossEl.textContent = "Loss window: " + (result.impact_forecast?.loss_window || "Unknown");
  dangerBox.appendChild(lossEl);

  leftCol.appendChild(dangerBox);

  const signalsSection = document.createElement("div");
  signalsSection.style.marginTop = "16px";
  const signalsLabel = document.createElement("div");
  signalsLabel.style.fontSize = "11px";
  signalsLabel.style.textTransform = "uppercase";
  signalsLabel.style.letterSpacing = "0.18em";
  signalsLabel.style.color = "#94a3b8";
  signalsLabel.textContent = "Manipulation signals";
  signalsSection.appendChild(signalsLabel);

  const points = (result.manipulation_map?.pressure_points || []).slice(0, 3);
  if (points.length === 0) {
    const noPoints = document.createElement("div");
    noPoints.style.marginTop = "10px";
    noPoints.style.fontSize = "13px";
    noPoints.style.color = "#cbd5e1";
    noPoints.textContent = "No detailed pressure points available.";
    signalsSection.appendChild(noPoints);
  } else {
    points.forEach((point) => {
      const pointEl = document.createElement("div");
      pointEl.style.padding = "10px 12px";
      pointEl.style.border = "1px solid rgba(51,65,85,1)";
      pointEl.style.borderRadius = "14px";
      pointEl.style.background = "#0f172a";
      pointEl.style.marginTop = "8px";

      const pLabel = document.createElement("div");
      pLabel.style.fontSize = "10px";
      pLabel.style.textTransform = "uppercase";
      pLabel.style.letterSpacing = "0.18em";
      pLabel.style.color = "#fda4af";
      pLabel.textContent = point.label;
      pointEl.appendChild(pLabel);

      const pTrigger = document.createElement("div");
      pTrigger.style.marginTop = "6px";
      pTrigger.style.fontSize = "13px";
      pTrigger.style.color = "white";
      pTrigger.textContent = point.trigger;
      pointEl.appendChild(pTrigger);

      const pMeaning = document.createElement("div");
      pMeaning.style.marginTop = "6px";
      pMeaning.style.fontSize = "12px";
      pMeaning.style.color = "#94a3b8";
      pMeaning.textContent = point.meaning;
      pointEl.appendChild(pMeaning);

      signalsSection.appendChild(pointEl);
    });
  }
  leftCol.appendChild(signalsSection);
  body.appendChild(leftCol);

  const rightCol = document.createElement("div");

  const pathBox = document.createElement("div");
  pathBox.style.padding = "16px";
  pathBox.style.borderRadius = "20px";
  pathBox.style.border = "1px solid rgba(51,65,85,1)";
  pathBox.style.background = "#0b1120";

  const pathLabel = document.createElement("div");
  pathLabel.style.fontSize = "11px";
  pathLabel.style.textTransform = "uppercase";
  pathLabel.style.letterSpacing = "0.18em";
  pathLabel.style.color = "#94a3b8";
  pathLabel.textContent = "Projected attack path";
  pathBox.appendChild(pathLabel);

  const steps = (result.impact_forecast?.escalation_path || []).slice(0, 4);
  if (steps.length === 0) {
    const noSteps = document.createElement("div");
    noSteps.style.marginTop = "10px";
    noSteps.style.fontSize = "13px";
    noSteps.style.color = "#cbd5e1";
    noSteps.textContent = "No escalation path available.";
    pathBox.appendChild(noSteps);
  } else {
    steps.forEach((step, index) => {
      const stepRow = document.createElement("div");
      stepRow.style.display = "flex";
      stepRow.style.gap = "10px";
      stepRow.style.alignItems = "flex-start";
      stepRow.style.marginTop = "10px";

      const stepNum = document.createElement("div");
      stepNum.style.minWidth = "24px";
      stepNum.style.height = "24px";
      stepNum.style.borderRadius = "999px";
      stepNum.style.background = "rgba(244,63,94,0.18)";
      stepNum.style.color = "#fecdd3";
      stepNum.style.display = "flex";
      stepNum.style.alignItems = "center";
      stepNum.style.justifyContent = "center";
      stepNum.style.fontSize = "12px";
      stepNum.textContent = String(index + 1);
      stepRow.appendChild(stepNum);

      const stepText = document.createElement("div");
      stepText.style.fontSize = "13px";
      stepText.style.color = "#e2e8f0";
      stepText.textContent = step;
      stepRow.appendChild(stepText);

      pathBox.appendChild(stepRow);
    });
  }
  rightCol.appendChild(pathBox);

  const safeBox = document.createElement("div");
  safeBox.style.marginTop = "16px";
  safeBox.style.padding = "16px";
  safeBox.style.borderRadius = "20px";
  safeBox.style.border = "1px solid rgba(34,211,238,0.25)";
  safeBox.style.background = "rgba(34,211,238,0.08)";

  const safeLabel = document.createElement("div");
  safeLabel.style.fontSize = "11px";
  safeLabel.style.textTransform = "uppercase";
  safeLabel.style.letterSpacing = "0.18em";
  safeLabel.style.color = "#67e8f9";
  safeLabel.textContent = "Safe alternative";
  safeBox.appendChild(safeLabel);

  const safeTextEl = document.createElement("div");
  safeTextEl.style.marginTop = "8px";
  safeTextEl.style.fontSize = "13px";
  safeTextEl.style.color = "#ecfeff";
  safeTextEl.textContent = result.impact_forecast?.safe_alternative || "Use an official and trusted channel.";
  safeBox.appendChild(safeTextEl);

  rightCol.appendChild(safeBox);

  const btnRow = document.createElement("div");
  btnRow.style.marginTop = "18px";
  btnRow.style.display = "flex";
  btnRow.style.gap = "10px";

  const leaveBtn = document.createElement("button");
  leaveBtn.id = "cyber-leave";
  leaveBtn.style.flex = "1";
  leaveBtn.style.padding = "10px";
  leaveBtn.style.border = "none";
  leaveBtn.style.borderRadius = "12px";
  leaveBtn.style.background = "#f97316";
  leaveBtn.style.color = "white";
  leaveBtn.style.cursor = "pointer";
  leaveBtn.style.fontWeight = "700";
  leaveBtn.textContent = "Leave Page";
  btnRow.appendChild(leaveBtn);

  const reviewBtn = document.createElement("button");
  reviewBtn.id = "cyber-review";
  reviewBtn.style.flex = "1";
  reviewBtn.style.padding = "10px";
  reviewBtn.style.border = "none";
  reviewBtn.style.borderRadius = "12px";
  reviewBtn.style.background = "#22d3ee";
  reviewBtn.style.color = "#082f49";
  reviewBtn.style.cursor = "pointer";
  reviewBtn.style.fontWeight = "700";
  reviewBtn.textContent = "Review Safely";
  btnRow.appendChild(reviewBtn);

  const proceedBtn = document.createElement("button");
  proceedBtn.id = "cyber-proceed";
  proceedBtn.style.flex = "1";
  proceedBtn.style.padding = "10px";
  proceedBtn.style.border = "1px solid rgba(71,85,105,1)";
  proceedBtn.style.borderRadius = "12px";
  proceedBtn.style.background = "transparent";
  proceedBtn.style.color = "white";
  proceedBtn.style.cursor = "pointer";
  proceedBtn.textContent = "Proceed Anyway";
  btnRow.appendChild(proceedBtn);

  rightCol.appendChild(btnRow);
  body.appendChild(rightCol);
  panel.appendChild(body);
  overlay.appendChild(panel);

  document.body.appendChild(overlay);
  setInteractiveState(true);

  document.getElementById("cyber-leave").onclick = () => window.location.replace("about:blank");
  document.getElementById("cyber-review").onclick = () => {
    overlay.remove();
    setInteractiveState(false);
  };
  document.getElementById("cyber-proceed").onclick = () => {
    if (options.force) {
      // The submit that opened this panel was already cancelled, so arm a
      // one-time bypass: without it the guard re-blocks every retry and
      // "Proceed Anyway" can never actually proceed.
      bypassSubmitGuard = true;
      currentRiskLevel = "Medium";
    }
    overlay.remove();
    setInteractiveState(false);
  };
}

function showBanner(result) {
  const existing = document.getElementById("cybershield-banner");
  if (existing) existing.remove();

  const banner = document.createElement("div");
  banner.id = "cybershield-banner";
  banner.style.position = "fixed";
  banner.style.top = "16px";
  banner.style.right = "16px";
  banner.style.zIndex = "999998";
  banner.style.background = result.risk_level === "High" ? "#7f1d1d" : "#1e293b";
  banner.style.color = "white";
  banner.style.padding = "16px";
  banner.style.borderRadius = "14px";
  banner.style.boxShadow = "0 10px 30px rgba(0,0,0,0.35)";
  banner.style.fontFamily = "system-ui, sans-serif";
  banner.style.maxWidth = "360px";
  const bTitle = document.createElement("div");
  bTitle.style.fontWeight = "700";
  bTitle.style.fontSize = "14px";
  bTitle.textContent = "AI CyberShield Alert";
  banner.appendChild(bTitle);

  const bArchetype = document.createElement("div");
  bArchetype.style.marginTop = "6px";
  bArchetype.style.fontSize = "12px";
  bArchetype.textContent = result.threat_casefile?.archetype || "Suspicious Pattern";
  banner.appendChild(bArchetype);

  const bRisk = document.createElement("div");
  bRisk.style.marginTop = "4px";
  bRisk.style.fontSize = "12px";
  const riskStrong = document.createElement("strong");
  riskStrong.textContent = (result.risk_level || "").toUpperCase();
  bRisk.appendChild(document.createTextNode("Risk: "));
  bRisk.appendChild(riskStrong);
  bRisk.appendChild(document.createTextNode(" | " + (result.scam_probability || 0) + "%"));
  banner.appendChild(bRisk);

  const bMsg = document.createElement("div");
  bMsg.style.marginTop = "8px";
  bMsg.style.fontSize = "12px";
  bMsg.style.color = "#e2e8f0";
  bMsg.textContent = result.impact_forecast?.intervention_message || (result.reasons || []).slice(0, 2).join(" • ");
  banner.appendChild(bMsg);

  const bBtnRow = document.createElement("div");
  bBtnRow.style.marginTop = "10px";
  bBtnRow.style.display = "flex";
  bBtnRow.style.gap = "8px";

  const investigateBtn = document.createElement("button");
  investigateBtn.id = "cyber-investigate";
  investigateBtn.style.flex = "1";
  investigateBtn.style.padding = "7px";
  investigateBtn.style.border = "none";
  investigateBtn.style.borderRadius = "8px";
  investigateBtn.style.background = "#22d3ee";
  investigateBtn.style.color = "#082f49";
  investigateBtn.style.cursor = "pointer";
  investigateBtn.style.fontWeight = "700";
  investigateBtn.textContent = "Investigate";
  bBtnRow.appendChild(investigateBtn);

  const closeBtn = document.createElement("button");
  closeBtn.id = "cyber-close";
  closeBtn.style.flex = "1";
  closeBtn.style.padding = "7px";
  closeBtn.style.border = "none";
  closeBtn.style.borderRadius = "8px";
  closeBtn.style.background = "#0f172a";
  closeBtn.style.color = "white";
  closeBtn.style.cursor = "pointer";
  closeBtn.textContent = "Dismiss";
  bBtnRow.appendChild(closeBtn);

  banner.appendChild(bBtnRow);

  document.body.appendChild(banner);
  document.getElementById("cyber-close").onclick = () => banner.remove();
  document.getElementById("cyber-investigate").onclick = () => showInterventionPanel(result);
}

function applyResult(result) {
  latestResult = result;
  currentRiskLevel = result.risk_level;
  highlightPage(result.highlights || []);
  attachSubmitGuard(result);

  if (result.risk_level === "High") {
    showBanner(result);
    chrome.storage.sync.get(["autoBlock"], (data) => {
      if (data.autoBlock) {
        showInterventionPanel(result);
      }
    });
  }
}

function scanCurrentPage() {
  const payload = {
    url: window.location.href,
    content: extractPageText(),
    signals: collectBehaviorSignals(),
  };

  // Initialize dynamic form monitoring on first scan
  initDynamicFormMonitoring();

  chrome.runtime.sendMessage({ type: "SCAN_PAGE", payload }, (response) => {
    if (response && response.ok && response.result) {
      applyResult(response.result);
      return;
    }

    const localResult = localHeuristicScan(payload.content, payload.url);
    applyResult(localResult);
    chrome.runtime.sendMessage({ type: "LOCAL_SCAN_RESULT", result: localResult });
  });
}

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === "SCAN_UPDATED" && message.result) {
    applyResult(message.result);
  }
  if (message.type === "REQUEST_SCAN") {
    scanCurrentPage();
  }
});

// Auto-scan once when the content script is injected (document_idle),
// so suspicious pages warn without the user opening the popup first.
(function autoScanOnLoad() {
  if (!window.location || !/^https?:$/.test(window.location.protocol)) return;
  const run = () => setTimeout(scanCurrentPage, 600);
  if (document.readyState === "complete" || document.readyState === "interactive") run();
  else window.addEventListener("load", run, { once: true });
})();
