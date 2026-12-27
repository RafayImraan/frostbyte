"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { motion } from "motion/react";
import { ArrowRight } from "lucide-react";
import { AnalysisResult, fetchHistory, getApiBaseUrl, getAuthHeaders, getHistory } from "../../lib/api";
import { SiteHeader } from "../../components/SiteHeader";
import { SiteFooter } from "../../components/SiteFooter";
import { CINEMA_EASE, ReadingProgress } from "../../components/MotionPrimitives";

type Metrics = {
  blocked_week: number;
  total_risk_saved: number;
  top_reports: { url: string; count: number }[];
};

type Cluster = {
  key: string;
  count: number;
  archetype: string;
  avgRisk: number;
  signatures: string[];
};

function buildClusters(history: AnalysisResult[]): Cluster[] {
  const map = new Map<string, Cluster>();
  history.forEach((item) => {
    const key = item.threat_casefile.archetype;
    const existing = map.get(key);
    const signatures = item.threat_casefile.campaign_signature.slice(0, 4);
    if (existing) {
      existing.count += 1;
      existing.avgRisk += item.scam_probability;
      existing.signatures = Array.from(new Set([...existing.signatures, ...signatures])).slice(0, 6);
      return;
    }
    map.set(key, {
      key,
      count: 1,
      archetype: item.threat_casefile.archetype,
      avgRisk: item.scam_probability,
      signatures,
    });
  });

  return Array.from(map.values())
    .map((cluster) => ({ ...cluster, avgRisk: Math.round(cluster.avgRisk / cluster.count) }))
    .sort((a, b) => b.count - a.count || b.avgRisk - a.avgRisk)
    .slice(0, 6);
}

function riskBadge(level: string) {
  if (level === "High") return "border-accent/40 bg-accentsoft text-accent";
  if (level === "Medium") return "border-warn/40 bg-warnsoft text-warn";
  return "border-ok/40 bg-oksoft text-ok";
}

export default function HistoryPage() {
  const [history, setHistory] = useState<AnalysisResult[]>([]);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [campaigns, setCampaigns] = useState<
    { campaign_id: string; category: string; scan_count: number; confidence: number; shared_indicators?: string[] }[]
  >([]);

  useEffect(() => {
    const load = async () => {
      try {
        setHistory(await fetchHistory());
      } catch {
        setHistory(getHistory());
      }
    };
    load();
    fetch(`${getApiBaseUrl()}/campaigns`, { headers: getAuthHeaders() })
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => setCampaigns(Array.isArray(data) ? data : []))
      .catch(() => {});
    fetch(`${getApiBaseUrl()}/metrics`, { headers: getAuthHeaders() })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => setMetrics(data))
      .catch(() => {});
  }, []);

  const clusters: Cluster[] =
    campaigns.length > 0
      ? campaigns.map((c) => ({
          key: c.campaign_id,
          count: c.scan_count || 1,
          archetype: `Campaign (${c.category})`,
          avgRisk: Math.round((c.confidence || 0.5) * 100),
          signatures: (c.shared_indicators || []).slice(0, 6),
        }))
      : buildClusters(history);

  return (
    <div className="min-h-screen bg-ink text-paper">
      <ReadingProgress />
      <SiteHeader active="history" />

      <div className="mx-auto max-w-[80rem] px-5 pb-20 sm:px-8">
        <section className="border-b border-darkline pb-10 pt-12 sm:pt-16">
          <div className="flex flex-col gap-6 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <p className="section-kicker">Archive</p>
              <h1 className="mt-4 text-[clamp(2.5rem,5.2vw,4.3rem)] font-extrabold leading-[0.95] tracking-[-0.045em] text-paper">
                History &amp;{" "}
                <span className="font-serif font-normal italic text-accent">clusters</span>
              </h1>
            </div>
            <Link href="/analyze" className="cta-primary btn-shutter self-start sm:self-auto">
              New scan <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>

          <div className="mt-10 grid gap-4 sm:grid-cols-3">
            <div className="rounded-2xl border border-darkline bg-inksurface p-5">
              <p className="font-mono text-[10.5px] uppercase tracking-[0.14em] text-inkmuted">
                Blocked / 7d
              </p>
              <p className="mt-3 font-mono text-4xl font-bold text-paper">
                {metrics?.blocked_week ?? "—"}
              </p>
            </div>
            <div className="rounded-2xl border border-darkline bg-inksurface p-5">
              <p className="font-mono text-[10.5px] uppercase tracking-[0.14em] text-inkmuted">
                Risk saved
              </p>
              <p className="mt-3 font-mono text-4xl font-bold text-accent">
                {metrics?.total_risk_saved ?? "—"}
              </p>
            </div>
            <div className="rounded-2xl border border-darkline bg-inksurface p-5">
              <p className="font-mono text-[10.5px] uppercase tracking-[0.14em] text-inkmuted">
                Clusters
              </p>
              <p className="mt-3 font-mono text-4xl font-bold text-ok">{clusters.length}</p>
            </div>
          </div>
        </section>

        <section className="mt-10 grid gap-8 lg:grid-cols-[0.82fr_1.18fr] lg:items-start">
          <div className="rounded-[1.35rem] border border-darkline bg-inksurface p-6">
            <p className="font-mono text-[10.5px] font-bold uppercase tracking-[0.16em] text-accent">
              Clusters
            </p>
            <div className="mt-5 space-y-3" role="list" aria-label="Campaign clusters">
              {clusters.length === 0 ? (
                <div className="rounded-xl border border-dashed border-darklinestrong p-5 font-mono text-[12px] text-inkmuted">
                  No clusters yet.
                </div>
              ) : (
                clusters.map((cluster, idx) => (
                  <motion.div
                    key={cluster.key}
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: idx * 0.05, duration: 0.4, ease: CINEMA_EASE }}
                    role="listitem"
                    aria-label={`Cluster: ${cluster.archetype}`}
                    className="rounded-xl border border-darkline bg-ink p-4"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-[15px] font-bold text-paper">{cluster.archetype}</p>
                        <p className="mt-0.5 font-mono text-[11px] text-inkmuted">
                          {cluster.count} scan{cluster.count === 1 ? "" : "s"}
                        </p>
                      </div>
                      <span className="font-mono text-[13px] font-bold text-accent">
                        {cluster.avgRisk}%
                      </span>
                    </div>
                    {cluster.signatures.length > 0 && (
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {cluster.signatures.map((sig) => (
                          <span
                            key={sig}
                            className="rounded-full border border-darkline bg-inksurface px-2.5 py-0.5 font-mono text-[10.5px] text-inksoft"
                          >
                            {sig}
                          </span>
                        ))}
                      </div>
                    )}
                  </motion.div>
                ))
              )}
            </div>
          </div>

          <div className="space-y-4" role="list" aria-label="Scan history">
            {history.length === 0 && (
              <div className="rounded-[1.35rem] border border-dashed border-darklinestrong bg-inksurface p-10 text-center">
                <p className="font-serif text-3xl text-paper">No scans yet.</p>
                <Link href="/analyze" className="cta-primary btn-shutter mt-6">
                  Run first scan <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
              </div>
            )}

            {history.map((item, idx) => (
              <motion.article
                key={`${item.id}-${item.created_at}`}
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: Math.min(idx * 0.05, 0.3), duration: 0.45, ease: CINEMA_EASE }}
                role="listitem"
                aria-label={`Scan: ${item.threat_casefile.archetype}`}
                className="rounded-[1.35rem] border border-darkline bg-inksurface p-6 transition-colors hover:border-darklinestrong"
              >
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[10.5px] font-bold uppercase tracking-[0.1em] ${riskBadge(
                          item.risk_level
                        )}`}
                      >
                        {item.risk_level}
                      </span>
                      <span className="font-mono text-[11px] text-inkmuted">
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </div>
                    <h2 className="mt-3 text-xl font-bold tracking-[-0.02em] text-paper">
                      {item.threat_casefile.archetype}
                    </h2>
                  </div>
                  <p className="font-mono text-3xl font-bold leading-none text-paper">
                    {item.scam_probability}%
                  </p>
                </div>

                <p className="mt-3 text-[14px] leading-6 text-inksoft">
                  {item.threat_casefile.narrative}
                </p>

                {item.threat_casefile.campaign_signature.length > 0 && (
                  <div className="mt-4 flex flex-wrap gap-1.5 border-t border-darkline pt-4">
                    {item.threat_casefile.campaign_signature.map((sig) => (
                      <span
                        key={sig}
                        className="rounded-full border border-accent/25 bg-accentsoft px-2.5 py-0.5 font-mono text-[10.5px] text-[#FF8C73]"
                      >
                        {sig}
                      </span>
                    ))}
                  </div>
                )}
              </motion.article>
            ))}
          </div>
        </section>
      </div>

      <SiteFooter />
    </div>
  );
}
