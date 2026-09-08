import { describe, it, expect } from "vitest";

describe("RiskMeter pure logic (clamping)", () => {
  const clampScore = (score: number) => Math.min(100, Math.max(0, score));

  it("clamps negative values to 0", () => {
    expect(clampScore(-10)).toBe(0);
  });

  it("clamps values above 100 to 100", () => {
    expect(clampScore(200)).toBe(100);
  });

  it("returns the score unchanged when within bounds", () => {
    expect(clampScore(50)).toBe(50);
  });

  it("returns 0 for score 0", () => {
    expect(clampScore(0)).toBe(0);
  });

  it("returns 100 for score 100", () => {
    expect(clampScore(100)).toBe(100);
  });
});

describe("RiskMeter gradient class selection", () => {
  const gradientFor = (score: number) => {
    const clamped = Math.min(100, Math.max(0, score));
    return clamped < 40 ? "from-emerald-400" : clamped < 70 ? "from-amber-400" : "from-rose-500";
  };

  it("returns emerald gradient for low risk scores", () => {
    expect(gradientFor(0)).toBe("from-emerald-400");
    expect(gradientFor(20)).toBe("from-emerald-400");
    expect(gradientFor(39)).toBe("from-emerald-400");
  });

  it("returns amber gradient for medium risk scores", () => {
    expect(gradientFor(40)).toBe("from-amber-400");
    expect(gradientFor(55)).toBe("from-amber-400");
    expect(gradientFor(69)).toBe("from-amber-400");
  });

  it("returns rose gradient for high risk scores", () => {
    expect(gradientFor(70)).toBe("from-rose-500");
    expect(gradientFor(90)).toBe("from-rose-500");
    expect(gradientFor(100)).toBe("from-rose-500");
  });
});

describe("ThreatFeedStatus badge style logic", () => {
  const STATUS_STYLES: Record<string, string> = {
    pending: "bg-amber-500/20 text-amber-200",
    hit: "bg-rose-500/20 text-rose-200",
    ok: "bg-emerald-500/20 text-emerald-200",
    cached: "bg-blue-500/20 text-blue-200",
    rate_limited: "bg-orange-500/20 text-orange-200",
    error: "bg-slate-500/20 text-slate-200",
    no_key: "bg-slate-600/40 text-slate-300",
    not_applicable: "bg-slate-600/40 text-slate-300",
    complete: "bg-emerald-500/20 text-emerald-200",
  };

  const labelMap: Record<string, string> = {
    urlhaus: "URLhaus (community feed)",
    virustotal: "VirusTotal",
  };

  const badgeStyle = (status: string) => STATUS_STYLES[status] ?? STATUS_STYLES.error;

  it("returns the correct style for each known status", () => {
    expect(badgeStyle("ok")).toBe(STATUS_STYLES.ok);
    expect(badgeStyle("hit")).toBe(STATUS_STYLES.hit);
    expect(badgeStyle("pending")).toBe(STATUS_STYLES.pending);
    expect(badgeStyle("rate_limited")).toBe(STATUS_STYLES.rate_limited);
    expect(badgeStyle("complete")).toBe(STATUS_STYLES.complete);
  });

  it("falls back to error style for unknown statuses", () => {
    expect(badgeStyle("unknown_thing")).toBe(STATUS_STYLES.error);
    expect(badgeStyle("")).toBe(STATUS_STYLES.error);
  });

  it("labelMap contains the expected feed keys", () => {
    expect(labelMap).toHaveProperty("urlhaus");
    expect(labelMap).toHaveProperty("virustotal");
  });

  it("filters statusMap entries to only relevant feeds", () => {
    const statusMap = { urlhaus: "ok", virustotal: "hit", random_feed: "ok" };
    const relevant = Object.entries(statusMap).filter(([key]) => key in labelMap);
    expect(relevant).toHaveLength(2);
    expect(relevant.map(([k]) => k)).toEqual(["urlhaus", "virustotal"]);
  });

  it("detects rate-limited feeds", () => {
    const values = ["ok", "rate_limited", "hit"];
    expect(values.some((v) => v === "rate_limited")).toBe(true);
  });

  it("detects error feeds", () => {
    const values = ["ok", "error"];
    expect(values.some((v) => v === "error")).toBe(true);
  });

  it("detects all not_applicable feeds", () => {
    const values = ["not_applicable", "not_applicable"];
    expect(values.every((v) => v === "not_applicable")).toBe(true);
  });

  it("detects mixed statuses as not all not_applicable", () => {
    const values = ["not_applicable", "ok"];
    expect(values.every((v) => v === "not_applicable")).toBe(false);
  });
});
