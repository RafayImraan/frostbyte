export type CategoryScores = {
  safe: number;
  spam: number;
  phishing: number;
  financial_scam: number;
  crypto_scam: number;
};

export type UrlFinding = {
  url: string;
  reputation: string;
  domain_age_days: number | null;
  phishing_similarity: string;
  notes: string[];
};

export type AnalysisResult = {
  id: string;
  input: string;
  scam_probability: number;
  risk_score: number;
  risk_level: "Low" | "Medium" | "High";
  categories: CategoryScores;
  reasons: string[];
  patterns: string[];
  url_findings: UrlFinding[];
  threat_intel_status: Record<string, string>;
  scan_status: string;
  analysis_mode: string;
  ai_provider: string;
  ai_model: string;
  highlights: string[];
  confidence: {
    low: number;
    mid: number;
    high: number;
    confidence: number;
  };
  behavior_signals: Record<string, unknown>;
  threat_casefile: {
    archetype: string;
    victim_persona: string;
    operator_tactic: string;
    attack_stage: string;
    next_move_prediction: string;
    possible_outcome: string;
    narrative: string;
    immediate_actions: string[];
    campaign_signature: string[];
    mutation_risk: number;
  };
  manipulation_map: {
    fear: number;
    urgency: number;
    authority: number;
    greed: number;
    trust: number;
    confusion: number;
    pressure_points: { label: string; trigger: string; meaning: string }[];
    summary: string;
  };
  impact_forecast: {
    primary_target: string;
    likely_damage: string;
    loss_window: string;
    intervention_message: string;
    safe_alternative: string;
    escalation_path: string[];
  };
  created_at: string;
};

const HISTORY_KEY = "cybershield-history";
const LATEST_KEY = "cybershield-latest";
let inMemoryLatest: AnalysisResult | null = null;
let persistPreference: boolean = true;
const STORAGE_TTL_MS = 24 * 60 * 60 * 1000;

function apiPath(path: string) {
  // In production (Vercel), same-origin API routes. In dev, proxy to Next.js
  // API routes which forward to the backend with server-side API key.
  return `/api${path}`;
}

async function fetchJson(path: string, init?: RequestInit): Promise<Response> {
  const res = await fetch(apiPath(path), {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  return res;
}

export async function analyzeMessage(message: string, consent: boolean): Promise<AnalysisResult> {
  const response = await fetchJson("/analyze", {
    method: "POST",
    body: JSON.stringify({ text: message, consent }),
  });
  if (!response.ok) {
    throw new Error("Analysis failed. Backend unavailable.");
  }
  const data = await response.json();
  return normalizeResult(data);
}

export async function fetchHistory(): Promise<AnalysisResult[]> {
  const response = await fetchJson("/history");
  if (!response.ok) {
    throw new Error("Failed to fetch history.");
  }
  const data = await response.json();
  return (data as AnalysisResult[]).map(normalizeResult);
}

export async function fetchScan(scanId: string): Promise<AnalysisResult> {
  const response = await fetchJson(`/scan/${scanId}`);
  if (!response.ok) {
    throw new Error("Failed to fetch scan.");
  }
  const data = await response.json();
  return normalizeResult(data);
}

export async function exportAll(format: "json" | "csv" = "json") {
  const response = await fetchJson(`/export?format=${format}`);
  if (!response.ok) {
    throw new Error("Failed to export.");
  }
  return response;
}

export async function fetchMetrics() {
  const response = await fetchJson("/metrics");
  if (!response.ok) {
    throw new Error("Failed to fetch metrics.");
  }
  return response.json();
}

export async function explainText(text: string, reasons: string[], riskLevel: string, scamProbability: number) {
  const response = await fetchJson("/explain", {
    method: "POST",
    body: JSON.stringify({ text, reasons, risk_level: riskLevel, scam_probability: scamProbability }),
  });
  if (!response.ok) {
    throw new Error("Explain failed.");
  }
  return response.json();
}

export async function submitReport(url: string, source?: string, notes?: string) {
  const response = await fetchJson("/report", {
    method: "POST",
    body: JSON.stringify({ url, source, notes }),
  });
  if (!response.ok) {
    throw new Error("Report failed.");
  }
  return response.json();
}

export async function scanImage(file: File, consent: boolean) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("consent", consent ? "true" : "false");
  const response = await fetch(apiPath("/scan-image"), {
    method: "POST",
    body: formData,
  });
  if (!response.ok) {
    throw new Error("Image scan failed.");
  }
  return response.json();
}

export async function fetchCampaigns() {
  const response = await fetchJson("/campaigns");
  if (!response.ok) {
    throw new Error("Failed to fetch campaigns.");
  }
  return response.json();
}

// Kept for backward compatibility — API key is now server-side only.
export function getApiKey(): string { return ""; }
export function setApiKey(_key: string) {}
export function clearApiKey() {}
export function getAuthHeaders(): Record<string, string> { return {}; }
export function getApiBaseUrl(): string { return "/api"; }

function storageGet(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Quota/private-mode: in-memory copy still works for this session.
  }
}

function storageRemove(key: string): void {
  try {
    localStorage.removeItem(key);
  } catch {
    // Ignore unavailable storage.
  }
}

function sanitizeForStorage(result: AnalysisResult): AnalysisResult {
  return { ...result, input: "[redacted]" };
}

function isExpired(timestamp: number): boolean {
  return Date.now() - timestamp > STORAGE_TTL_MS;
}

function getStorageMeta(): { storedAt: number } | null {
  try {
    const raw = localStorage.getItem(LATEST_KEY + "-meta");
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function saveLatest(result: AnalysisResult, persist?: boolean) {
  if (typeof window === "undefined") return;
  if (typeof persist === "boolean") {
    persistPreference = persist;
  }
  inMemoryLatest = result;
  if (!persistPreference) return;
  const sanitized = sanitizeForStorage(result);
  storageSet(LATEST_KEY, JSON.stringify(sanitized));
  storageSet(LATEST_KEY + "-meta", JSON.stringify({ storedAt: Date.now() }));
  const history = getHistory();
  history.unshift(sanitized);
  storageSet(HISTORY_KEY, JSON.stringify(history.slice(0, 50)));
}

export function getLatest(): AnalysisResult | null {
  if (typeof window === "undefined") return null;
  if (inMemoryLatest) return inMemoryLatest;
  const meta = getStorageMeta();
  if (meta && isExpired(meta.storedAt)) {
    storageRemove(LATEST_KEY);
    storageRemove(LATEST_KEY + "-meta");
    return null;
  }
  const raw = storageGet(LATEST_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    return normalizeResult(parsed as AnalysisResult);
  } catch {
    return null;
  }
}

export function getHistory(): AnalysisResult[] {
  if (typeof window === "undefined") return [];
  const raw = storageGet(HISTORY_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((entry) => entry && typeof entry === "object")
      .map((entry) => normalizeResult(entry as AnalysisResult));
  } catch {
    return [];
  }
}

function normalizeResult(data: AnalysisResult): AnalysisResult {
  const d = (data && typeof data === "object" ? data : {}) as Partial<AnalysisResult> &
    Record<string, unknown>;
  const asArray = <T,>(value: unknown): T[] => (Array.isArray(value) ? (value as T[]) : []);
  const asObject = (value: unknown): Record<string, unknown> =>
    value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  const finiteOr = (value: unknown, fallback: number): number =>
    typeof value === "number" && Number.isFinite(value) ? value : fallback;

  const status = asObject(d.threat_intel_status) as Record<string, string>;
  const conf = asObject(d.confidence) as Partial<AnalysisResult["confidence"]>;
  const cf = asObject(d.threat_casefile) as Partial<AnalysisResult["threat_casefile"]>;
  const mm = asObject(d.manipulation_map) as Partial<AnalysisResult["manipulation_map"]>;
  const imp = asObject(d.impact_forecast) as Partial<AnalysisResult["impact_forecast"]>;

  return {
    ...data,
    id: typeof d.id === "string" ? d.id : "",
    input: typeof d.input === "string" ? d.input : "",
    scam_probability: finiteOr(d.scam_probability, 0),
    risk_score: finiteOr(d.risk_score, 0),
    risk_level:
      d.risk_level === "High" || d.risk_level === "Medium" || d.risk_level === "Low"
        ? d.risk_level
        : "Low",
    categories: {
      safe: 1,
      spam: 0,
      phishing: 0,
      financial_scam: 0,
      crypto_scam: 0,
      ...(asObject(d.categories) as Partial<CategoryScores>),
    },
    reasons: asArray<string>(d.reasons),
    patterns: asArray<string>(d.patterns),
    url_findings: asArray<UrlFinding>(d.url_findings).map((finding) => {
      const f = asObject(finding);
      return {
        url: typeof f.url === "string" ? f.url : "",
        reputation: typeof f.reputation === "string" ? f.reputation : "Unknown",
        domain_age_days: typeof f.domain_age_days === "number" ? f.domain_age_days : null,
        phishing_similarity:
          typeof f.phishing_similarity === "string" ? f.phishing_similarity : "Low",
        notes: asArray<string>(f.notes),
      };
    }),
    threat_intel_status:
      Object.keys(status).length > 0 ? status : { urlhaus: "unknown", virustotal: "unknown" },
    scan_status: typeof d.scan_status === "string" && d.scan_status ? d.scan_status : "complete",
    analysis_mode: typeof d.analysis_mode === "string" && d.analysis_mode ? d.analysis_mode : "unknown",
    ai_provider:
      typeof d.ai_provider === "string" && d.ai_provider ? d.ai_provider : "heuristic-intelligence",
    ai_model:
      typeof d.ai_model === "string" && d.ai_model ? d.ai_model : "behavioral-risk-engine",
    highlights: asArray<string>(d.highlights),
    confidence: {
      low: finiteOr(conf.low, 0),
      mid: finiteOr(conf.mid, 0),
      high: finiteOr(conf.high, 0),
      confidence: finiteOr(conf.confidence, 0),
    },
    behavior_signals: asObject(d.behavior_signals),
    threat_casefile: {
      archetype: "Unclassified Threat",
      victim_persona: "General-purpose target",
      operator_tactic: "Unknown",
      attack_stage: "Unknown",
      next_move_prediction: "No prediction available.",
      possible_outcome: "Unknown",
      narrative: "No casefile available.",
      mutation_risk: 0,
      ...cf,
      immediate_actions: asArray<string>(cf.immediate_actions),
      campaign_signature: asArray<string>(cf.campaign_signature),
    },
    manipulation_map: {
      fear: 0,
      urgency: 0,
      authority: 0,
      greed: 0,
      trust: 0,
      confusion: 0,
      summary: "No manipulation map available.",
      ...mm,
      pressure_points: asArray<AnalysisResult["manipulation_map"]["pressure_points"][number]>(
        mm.pressure_points
      ),
    },
    impact_forecast: {
      primary_target: "Unknown",
      likely_damage: "Unknown",
      loss_window: "Unknown",
      intervention_message: "Pause and verify before taking action.",
      safe_alternative: "Use an official and trusted channel.",
      ...imp,
      escalation_path: asArray<string>(imp.escalation_path),
    },
    created_at: typeof d.created_at === "string" ? d.created_at : "",
  };
}
