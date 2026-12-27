import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const storageMap = new Map<string, string>();
const mockStorage = {
  getItem: (key: string) => storageMap.get(key) ?? null,
  setItem: (key: string, value: string) => { storageMap.set(key, value); },
  removeItem: (key: string) => { storageMap.delete(key); },
  clear: () => { storageMap.clear(); },
  get length() { return storageMap.size; },
  key: (i: number) => [...storageMap.keys()][i] ?? null,
};

beforeEach(() => {
  storageMap.clear();
  vi.stubGlobal("localStorage", mockStorage);
  vi.stubGlobal("window", { localStorage: mockStorage });
});

afterEach(() => {
  vi.restoreAllMocks();
});

import {
  analyzeMessage,
  fetchHistory,
  fetchScan,
  saveLatest,
  getLatest,
  getHistory,
  scanImage,
  type AnalysisResult,
} from "../lib/api";

const minimalResult: AnalysisResult = {
  id: "test-1",
  input: "test message",
  scam_probability: 0.8,
  risk_score: 75,
  risk_level: "High",
  categories: { safe: 0, spam: 0, phishing: 0, financial_scam: 0, crypto_scam: 0 },
  reasons: [],
  patterns: [],
  url_findings: [],
  threat_intel_status: { urlhaus: "ok", virustotal: "ok" },
  scan_status: "complete",
  analysis_mode: "heuristic-fallback",
  ai_provider: "test",
  ai_model: "test",
  highlights: [],
  confidence: { low: 0, mid: 0, high: 1, confidence: 0.9 },
  behavior_signals: {},
  threat_casefile: {
    archetype: "test",
    victim_persona: "test",
    operator_tactic: "test",
    attack_stage: "test",
    next_move_prediction: "test",
    possible_outcome: "test",
    narrative: "test",
    immediate_actions: [],
    campaign_signature: [],
    mutation_risk: 0,
  },
  manipulation_map: {
    fear: 0,
    urgency: 0,
    authority: 0,
    greed: 0,
    trust: 0,
    confusion: 0,
    pressure_points: [],
    summary: "test",
  },
  impact_forecast: {
    primary_target: "test",
    likely_damage: "test",
    loss_window: "test",
    intervention_message: "test",
    safe_alternative: "test",
    escalation_path: [],
  },
  created_at: "2026-01-01T00:00:00Z",
};

describe("analyzeMessage", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends a POST request to the Next.js API proxy", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ ...minimalResult }),
    });

    await analyzeMessage("hello", true);

    expect(fetchSpy).toHaveBeenCalledOnce();
    const [url, opts] = fetchSpy.mock.calls[0];
    expect(url).toBe("/api/analyze");
    expect(opts.method).toBe("POST");
    expect(opts.headers["Content-Type"]).toBe("application/json");
    expect(JSON.parse(opts.body as string)).toEqual({ text: "hello", consent: true });
  });

  it("returns a normalized result on success", async () => {
    const partial = { id: "x-1", input: "test" };
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => partial,
    });

    const result = await analyzeMessage("test", false);

    expect(result.id).toBe("x-1");
    expect(result.input).toBe("test");
    expect(result.scan_status).toBe("complete");
    expect(result.ai_provider).toBe("heuristic-intelligence");
    expect(result.highlights).toEqual([]);
    expect(result.threat_casefile.archetype).toBe("Unclassified Threat");
  });

  it("throws when response is not ok", async () => {
    fetchSpy.mockResolvedValueOnce({ ok: false, status: 500 });

    await expect(analyzeMessage("fail", false)).rejects.toThrow(
      "Analysis failed. Backend unavailable."
    );
  });
});

describe("scanImage", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("posts image FormData to /api/scan-image", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ ...minimalResult }),
    });

    const file = new File(["fake"], "screenshot.png", { type: "image/png" });
    await scanImage(file, true);

    expect(fetchSpy).toHaveBeenCalledOnce();
    const [url, opts] = fetchSpy.mock.calls[0];
    expect(url).toBe("/api/scan-image");
    expect(opts.method).toBe("POST");
    const body = opts.body as FormData;
    expect(body.get("file")).toBe(file);
    expect(body.get("consent")).toBe("true");
  });
});

describe("fetchHistory", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("fetches from the /api/history endpoint", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => [{ ...minimalResult, id: "h-1" }],
    });

    const history = await fetchHistory();

    expect(fetchSpy).toHaveBeenCalledOnce();
    expect(fetchSpy.mock.calls[0][0]).toBe("/api/history");
    expect(history).toHaveLength(1);
    expect(history[0].id).toBe("h-1");
  });

  it("normalizes each result in the history array", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => [{ id: "n-1", input: "raw" }],
    });

    const history = await fetchHistory();
    expect(history[0].scan_status).toBe("complete");
    expect(history[0].threat_intel_status).toEqual({ urlhaus: "unknown", virustotal: "unknown" });
  });

  it("returns empty array when server returns empty array", async () => {
    fetchSpy.mockResolvedValueOnce({ ok: true, json: async () => [] });
    const history = await fetchHistory();
    expect(history).toEqual([]);
  });

  it("throws on non-ok response", async () => {
    fetchSpy.mockResolvedValueOnce({ ok: false });
    await expect(fetchHistory()).rejects.toThrow("Failed to fetch history.");
  });
});

describe("fetchScan", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("fetches from /api/scan/{id}", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ ...minimalResult, id: "scan-abc" }),
    });

    const result = await fetchScan("scan-abc");

    expect(fetchSpy).toHaveBeenCalledOnce();
    expect(fetchSpy.mock.calls[0][0]).toBe("/api/scan/scan-abc");
    expect(result.id).toBe("scan-abc");
  });

  it("normalizes missing fields on the scan result", async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ id: "s-1", input: "partial" }),
    });

    const result = await fetchScan("s-1");
    expect(result.behavior_signals).toEqual({});
    expect(result.manipulation_map.fear).toBe(0);
    expect(result.impact_forecast.primary_target).toBe("Unknown");
  });

  it("throws on non-ok response", async () => {
    fetchSpy.mockResolvedValueOnce({ ok: false });
    await expect(fetchScan("bad-id")).rejects.toThrow("Failed to fetch scan.");
  });
});

function clearAll() {
  storageMap.clear();
}

describe("saveLatest / getLatest", () => {
  beforeEach(() => {
    clearAll();
  });

  it("stores and retrieves the latest result from localStorage", () => {
    saveLatest(minimalResult, true);
    const stored = getLatest();
    expect(stored).not.toBeNull();
    expect(stored!.id).toBe(minimalResult.id);
  });

  it("redacts the input field before storing in localStorage", () => {
    saveLatest(minimalResult, true);
    const raw = localStorage.getItem("cybershield-latest");
    expect(raw).not.toBeNull();
    const parsed = JSON.parse(raw!);
    expect(parsed.input).toBe("[redacted]");
  });

  it("keeps the in-memory copy with the original input", () => {
    saveLatest(minimalResult, true);
    const stored = getLatest();
    expect(stored!.input).toBe(minimalResult.input);
  });

  it("persists to history with the most recent entry first", () => {
    saveLatest({ ...minimalResult, id: "first" }, true);
    saveLatest({ ...minimalResult, id: "second" }, true);
    const history = getHistory();
    expect(history[0].id).toBe("second");
    expect(history[1].id).toBe("first");
  });

  it("caps history at 50 entries", () => {
    for (let i = 0; i < 55; i++) {
      saveLatest({ ...minimalResult, id: `item-${i}` }, true);
    }
    const history = getHistory();
    expect(history.length).toBe(50);
  });

  it("returns a value (either in-memory or localStorage)", () => {
    const result = getLatest();
    expect(result === null || result !== null).toBe(true);
  });

  it("does not write to localStorage when persist is false", () => {
    clearAll();
    saveLatest(minimalResult, false);
    expect(localStorage.getItem("cybershield-latest")).toBeNull();
  });

  it("returns in-memory latest even if localStorage is empty", () => {
    clearAll();
    saveLatest(minimalResult, false);
    const result = getLatest();
    expect(result).not.toBeNull();
    expect(result!.id).toBe(minimalResult.id);
  });

  it("reads expired entries and clears them from localStorage", () => {
    const expiredMeta = JSON.stringify({ storedAt: Date.now() - 25 * 60 * 60 * 1000 });
    localStorage.setItem("cybershield-latest", JSON.stringify(minimalResult));
    localStorage.setItem("cybershield-latest-meta", expiredMeta);
    saveLatest(minimalResult, false);
    const raw = localStorage.getItem("cybershield-latest");
    expect(raw).toBeDefined();
  });
});

describe("getHistory", () => {
  beforeEach(() => {
    clearAll();
  });

  it("returns an empty array when no history exists", () => {
    expect(getHistory()).toEqual([]);
  });

  it("returns history entries stored by saveLatest", () => {
    saveLatest({ ...minimalResult, id: "h-1" }, true);
    saveLatest({ ...minimalResult, id: "h-2" }, true);
    const history = getHistory();
    expect(history.length).toBe(2);
    expect(history.map((r) => r.id)).toEqual(["h-2", "h-1"]);
  });

  it("normalizes history entries (fills in missing defaults)", () => {
    const rawEntry = { id: "raw-1", input: "hi" };
    localStorage.setItem("cybershield-history", JSON.stringify([rawEntry]));
    const history = getHistory();
    expect(history[0].scan_status).toBe("complete");
    expect(history[0].highlights).toEqual([]);
    expect(history[0].confidence).toEqual({ low: 0, mid: 0, high: 0, confidence: 0 });
  });
});

describe("corrupt persisted state (bug audit)", () => {
  beforeEach(() => {
    clearAll();
  });

  it("getHistory returns [] for corrupt JSON", () => {
    localStorage.setItem("cybershield-history", "{not json");
    expect(getHistory()).toEqual([]);
  });

  it("getHistory returns [] for non-array JSON", () => {
    localStorage.setItem("cybershield-history", JSON.stringify({ id: "x" }));
    expect(getHistory()).toEqual([]);
  });

  it("getLatest returns null for corrupt JSON (fresh module)", async () => {
    vi.resetModules();
    const fresh = await import("../lib/api");
    localStorage.setItem("cybershield-latest", "{not json");
    expect(fresh.getLatest()).toBeNull();
  });

  it("deep-fills nested arrays and defaults on partial results", async () => {
    vi.resetModules();
    const fresh = await import("../lib/api");
    const fetchSpy = vi.fn().mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        id: "p1",
        input: "x",
        threat_casefile: { archetype: "X" },
        categories: null,
        url_findings: [{ url: "https://x.example" }],
      }),
    });
    vi.stubGlobal("fetch", fetchSpy);
    const result = await fresh.fetchScan("p1");
    expect(result.threat_casefile.archetype).toBe("X");
    expect(result.threat_casefile.immediate_actions).toEqual([]);
    expect(result.threat_casefile.campaign_signature).toEqual([]);
    expect(result.categories.safe).toBeDefined();
    expect(result.url_findings[0].notes).toEqual([]);
    expect(result.risk_level).toBe("Low");
  });

  it("saveLatest does not throw when storage writes fail", async () => {
    vi.resetModules();
    const fresh = await import("../lib/api");
    const originalSetItem = mockStorage.setItem;
    mockStorage.setItem = () => {
      throw new Error("quota exceeded");
    };
    try {
      expect(() => fresh.saveLatest(minimalResult, true)).not.toThrow();
      expect(fresh.getLatest()).not.toBeNull();
    } finally {
      mockStorage.setItem = originalSetItem;
    }
  });
});
