/**
 * Extension unit tests for pure functions extracted from content.js and background.js.
 * Run with: node extension/__tests__/test.js
 */

const assert = require("assert");

// ─── Extracted functions from content.js (localHeuristicScan, collectBehaviorSignals) ───

const URGENCY = ["act now", "urgent", "immediately", "verify immediately", "account suspended", "limited time"];
const REWARD = ["you won", "free money", "lottery", "reward", "claim your prize"];
const AUTHORITY = ["your bank", "government notice", "irs", "security team", "support desk"];
const FINANCIAL = ["send payment", "transfer funds", "wire", "gift card", "bank transfer"];
const CRYPTO = ["crypto wallet", "seed phrase", "airdrop", "wallet", "bitcoin", "eth"];
const SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "update", "claim", "wallet", "seed"];

function termBoundaryHit(text, phrase) {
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

  return {
    id: `local-${Date.now()}`,
    url,
    scam_probability: Math.min(95, score),
    risk_score: Math.min(100, score),
    risk_level: riskLevel,
    reasons: reasons.length ? reasons : ["Offline heuristic scan"],
    highlights: highlights.slice(0, 10),
    scan_status: "offline",
  };
}

function riskRank(result) {
  const levelRank = { Low: 1, Medium: 2, High: 3 };
  return (levelRank[result?.risk_level] || 0) * 1000 + (result?.scam_probability || 0);
}

function collectBehaviorSignals(doc) {
  const forms = Array.from(doc.querySelectorAll("form"));
  const passwordInputs = Array.from(doc.querySelectorAll('input[type="password"]'));
  const emailInputs = Array.from(doc.querySelectorAll('input[type="email"], input[name*="email" i]'));
  const otpInputs = Array.from(
    doc.querySelectorAll('input[name*="otp" i], input[name*="code" i], input[id*="otp" i], input[id*="code" i], input[autocomplete="one-time-code"]')
  );
  const hiddenInputs = Array.from(doc.querySelectorAll('input[type="hidden"]'));
  const walletPatterns = /(0x[a-fA-F0-9]{40})|([13][a-km-zA-HJ-NP-Z1-9]{25,34})|(bc1[ac-hj-np-z02-9]{25,60})/g;
  const hasWallet = walletPatterns.test(doc.body ? doc.body.innerText : "");
  const popups = Array.from(doc.querySelectorAll('[role="dialog"], .modal, .popup, .overlay'));
  const metaRefresh = doc.querySelector('meta[http-equiv="refresh"]');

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
  if (otpInputs.length > 0) {
    behaviorScore += 18;
    reasons.push("OTP or one-time code collection detected");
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

// ─── Tests ───

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (err) {
    failed++;
    console.log(`  ✗ ${name}`);
    console.log(`    ${err.message}`);
  }
}

console.log("\n=== localHeuristicScan ===");

test("returns Low risk for safe text", () => {
  const result = localHeuristicScan("Hello, this is a normal email about lunch", "https://example.com");
  assert.strictEqual(result.risk_level, "Low");
  assert.strictEqual(result.scan_status, "offline");
  assert.ok(result.id.startsWith("local-"));
});

test("detects urgency language", () => {
  const result = localHeuristicScan("Account suspended! Act now immediately! Verify immediately!", "https://example.com");
  assert.ok(result.reasons.some((r) => r.includes("Urgent")));
  assert.ok(result.scam_probability > 10);
  assert.ok(result.highlights.length > 0);
});

test("detects reward bait", () => {
  const result = localHeuristicScan("You won a free money lottery! Claim your prize now!", "https://example.com");
  assert.ok(result.reasons.some((r) => r.includes("Reward")));
});

test("detects financial request", () => {
  const result = localHeuristicScan("Please send payment via wire transfer immediately", "https://example.com");
  assert.ok(result.reasons.some((r) => r.includes("Financial")));
});

test("detects crypto scam", () => {
  const result = localHeuristicScan("Connect your crypto wallet and share your seed phrase for airdrop", "https://example.com");
  assert.ok(result.reasons.some((r) => r.includes("Crypto")));
});

test("detects authority impersonation", () => {
  const result = localHeuristicScan("This is the security team from your bank. Verify immediately.", "https://example.com");
  assert.ok(result.reasons.some((r) => r.includes("Authority")));
});

test("returns correct URL", () => {
  const result = localHeuristicScan("normal text", "https://test.com/page");
  assert.strictEqual(result.url, "https://test.com/page");
});

test("caps scam_probability at 95", () => {
  const text = "act now immediately urgent account suspended send payment wire transfer crypto wallet seed phrase you won free money lottery";
  const result = localHeuristicScan(text, "https://evil.com");
  assert.ok(result.scam_probability <= 95);
});

test("does not flag benign words containing trigger substrings", () => {
  const result = localHeuristicScan("We are together now, dinner is hotpot at the ethnic place.", "https://example.com");
  assert.strictEqual(result.risk_level, "Low");
  assert.ok(!result.reasons.some((r) => r.includes("Crypto")));
});

test("caps risk_score at 100", () => {
  const text = "act now immediately urgent account suspended send payment wire transfer crypto wallet seed phrase you won free money lottery";
  const result = localHeuristicScan(text, "https://evil.com");
  assert.ok(result.risk_score <= 100);
});

console.log("\n=== riskRank ===");

test("ranks High above Medium", () => {
  const high = { risk_level: "High", scam_probability: 80 };
  const medium = { risk_level: "Medium", scam_probability: 80 };
  assert.ok(riskRank(high) > riskRank(medium));
});

test("ranks Medium above Low", () => {
  const medium = { risk_level: "Medium", scam_probability: 50 };
  const low = { risk_level: "Low", scam_probability: 50 };
  assert.ok(riskRank(medium) > riskRank(low));
});

test("handles null/undefined gracefully", () => {
  assert.strictEqual(riskRank(null), 0);
  assert.strictEqual(riskRank(undefined), 0);
  assert.strictEqual(riskRank({}), 0);
});

test("higher probability ranks higher at same level", () => {
  const a = { risk_level: "High", scam_probability: 90 };
  const b = { risk_level: "High", scam_probability: 70 };
  assert.ok(riskRank(a) > riskRank(b));
});

console.log("\n=== collectBehaviorSignals ===");

function createDocument(html) {
  return {
    querySelectorAll: (selector) => {
      const results = [];
      if (selector === "form" && html.includes("<form")) results.push({});
      if (selector.includes("password") && html.includes('type="password"')) results.push({});
      if (selector.includes("email") && html.includes('type="email"')) results.push({});
      if (selector.includes("otp") && html.includes('name="otp"')) results.push({});
      if (selector.includes("hidden") && html.includes('type="hidden"')) {
        for (let i = 0; i < 6; i++) results.push({});
      }
      return results;
    },
    querySelector: (selector) => {
      if (selector.includes("refresh") && html.includes('http-equiv="refresh"')) return {};
      return null;
    },
    body: { innerText: html },
  };
}

test("detects password field", () => {
  const doc = createDocument('<input type="password" />');
  const signals = collectBehaviorSignals(doc);
  assert.strictEqual(signals.password_fields, 1);
  assert.ok(signals.behavior_reasons.some((r) => r.includes("Login form")));
});

test("detects hidden inputs", () => {
  const doc = createDocument('<input type="hidden" /><input type="hidden" /><input type="hidden" /><input type="hidden" /><input type="hidden" /><input type="hidden" />');
  const signals = collectBehaviorSignals(doc);
  assert.strictEqual(signals.hidden_inputs, 6);
  assert.ok(signals.behavior_reasons.some((r) => r.includes("Hidden inputs")));
});

test("detects OTP field", () => {
  const doc = createDocument('<input name="otp" />');
  const signals = collectBehaviorSignals(doc);
  assert.strictEqual(signals.otp_fields, 1);
  assert.ok(signals.behavior_reasons.some((r) => r.includes("OTP")));
});

test("returns zero behavior score for clean page", () => {
  const doc = createDocument("<p>Normal page</p>");
  const signals = collectBehaviorSignals(doc);
  assert.strictEqual(signals.behavior_score, 0);
  assert.strictEqual(signals.behavior_reasons.length, 0);
});

// ─── Wiring regression checks (autopsy 2026-12-26): shipped files, not copies ───
const fs = require("fs");
const path = require("path");
const extDir = path.join(__dirname, "..");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const contentSrc = fs.readFileSync(path.join(extDir, "content.js"), "utf8");
const popupSrc = fs.readFileSync(path.join(extDir, "popup.js"), "utf8");

test("manifest declares content_scripts (auto-scan wiring)", () => {
  assert.ok(Array.isArray(manifest.content_scripts) && manifest.content_scripts.length > 0);
  assert.ok(manifest.content_scripts[0].js.includes("content.js"));
});

test("content.js parses and uses childList MutationObserver type", () => {
  assert.ok(contentSrc.includes('"childList"'));
  assert.ok(!contentSrc.includes('"childAdded"'));
});

test("content.js has no duplicate safeText identifier (fatal SyntaxError regression)", () => {
  const constDecls = contentSrc.match(/const safeText\b/g) || [];
  assert.strictEqual(constDecls.length, 0);
});

test("popup.js has exactly one report-admin handler and settings init", () => {
  const handlers = popupSrc.match(/getElementById\("report-admin"\)\.addEventListener/g) || [];
  assert.strictEqual(handlers.length, 1);
  assert.ok(popupSrc.includes("api-key-input"));
});

const backgroundSrc = fs.readFileSync(path.join(extDir, "background.js"), "utf8");

test("background polling survives service-worker restarts (top-level listener)", () => {
  assert.ok(backgroundSrc.includes("pollScanTabs"));
  assert.ok(!backgroundSrc.includes("removeListener(listener)"));
});

test("intervention panel buttons excluded from blocked state; Proceed arms bypass", () => {
  assert.ok(contentSrc.includes('closest("#cybershield-intervention'));
  assert.ok(contentSrc.includes("bypassSubmitGuard = true"));
});

test("content.js has exactly one escapeRegExp definition", () => {
  const decls = contentSrc.match(/function escapeRegExp/g) || [];
  assert.strictEqual(decls.length, 1);
});

console.log(`\n=== Results: ${passed} passed, ${failed} failed ===\n`);
process.exit(failed > 0 ? 1 : 0);
