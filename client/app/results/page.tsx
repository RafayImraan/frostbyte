"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { AnalysisResult, fetchScan, getApiBaseUrl, getAuthHeaders, getLatest, saveLatest } from "../../lib/api";
import {
  AnimatedList,
  CollapsiblePanel,
  ConsoleHeader,
  CountUp,
  EmptyState,
  MetricTile,
  RadarVisual,
  RiskDial,
  SplitText,
  SpotlightCard,
  StatusPill,
  type Tone,
} from "../../components/analysis/AnalysisUI";
import { SiteFooter } from "../../components/SiteFooter";
import { ReadingProgress } from "../../components/MotionPrimitives";

const manipulationKeys = [
  { key: "fear", label: "Fear" },
  { key: "urgency", label: "Urgency" },
  { key: "authority", label: "Authority" },
  { key: "greed", label: "Greed" },
  { key: "trust", label: "Trust Hijack" },
  { key: "confusion", label: "Confusion" },
] as const;

const categoryLabels: Record<string, string> = {
  safe: "Safe",
  spam: "Spam",
  phishing: "Phishing",
  financial_scam: "Financial scam",
  crypto_scam: "Crypto scam",
};

const modeLabels: Record<string, string> = {
  "ml-model": "ML model",
  "heuristic-fallback": "Heuristic fallback",
  "ml-with-heuristic": "ML + heuristic",
  unknown: "Unknown",
};

const sourceLabels: Record<string, string> = {
  urlhaus: "URLhaus",
  virustotal: "VirusTotal",
  openphish: "OpenPhish",
  phishtank_feed: "PhishTank feed",
};

function formatMode(mode: string) {
  return modeLabels[mode] ?? mode;
}

function formatCategory(key: string) {
  return categoryLabels[key] ?? key.replace(/_/g, " ");
}

function statusMeta(status: string): { label: string; tone: Tone } {
  if (status === "hit") return { label: "Match", tone: "rose" };
  if (status === "pending") return { label: "Pending", tone: "amber" };
  if (status === "rate_limited") return { label: "Rate limited", tone: "amber" };
  if (status === "error") return { label: "Error", tone: "rose" };
  if (status === "ok") return { label: "Checked", tone: "emerald" };
  if (status === "cached") return { label: "Cached", tone: "emerald" };
  if (status === "no_key") return { label: "Key missing", tone: "cyan" };
  if (status === "not_applicable") return { label: "Not applicable", tone: "cyan" };
  return { label: status.replace(/_/g, " "), tone: "cyan" };
}

function formatDomainAge(days: number | null) {
  return days === null ? "Unknown" : `${days.toLocaleString()} days`;
}

export default function ResultsPage() {
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [explanation, setExplanation] = useState("");
  const [explaining, setExplaining] = useState(false);
  const [pollError, setPollError] = useState<string | null>(null);

  useEffect(() => {
    setResult(getLatest());
  }, []);

  useEffect(() => {
    if (!result || result.scan_status !== "pending") return;
    const interval = setInterval(async () => {
      try {
        const updated = await fetchScan(result.id);
        setResult(updated);
        saveLatest(updated);
        setPollError(null);
        if (updated.scan_status !== "pending") clearInterval(interval);
      } catch {
        setPollError("Threat intelligence enrichment could not be refreshed. The last available casefile is shown below.");
        clearInterval(interval);
      }
    }, 3500);
    return () => clearInterval(interval);
  }, [result]);

  if (!result) {
    return (
      <div className="analysis-page">
        <ConsoleHeader active="results" />
        <div className="analysis-shell">
          <EmptyState
            title="No active casefile yet."
            description="Run a scan to generate the current intelligence output, including detection evidence, attacker intent, and safer response guidance."
            actionLabel="Open analyzer"
            href="/analyze"
          />
        </div>
        <SiteFooter />
      </div>
    );
  }

  const casefile = result.threat_casefile;
  const impact = result.impact_forecast;
  const manipulation = result.manipulation_map;
  const riskTone: Tone =
    result.risk_level === "High" ? "rose" : result.risk_level === "Medium" ? "amber" : "emerald";
  const scanTone: Tone = result.scan_status === "pending" ? "amber" : "emerald";
  const confidencePct = Math.round(result.confidence.confidence * 100);
  const topCategory = Object.entries(result.categories).sort((a, b) => b[1] - a[1])[0];
  const modeLabel = formatMode(result.analysis_mode);
  const intelEntries = Object.entries(result.threat_intel_status);
  const createdAt = new Date(result.created_at).toLocaleString();

  return (
    <div className="analysis-page">
      <ReadingProgress />
      <ConsoleHeader active="results" />

      <div className="analysis-shell">
        <section className="analysis-result-hero">
          <div>
            <div className="analysis-result-kicker-row">
              <p className="section-kicker">Threat casefile</p>
              <StatusPill label={`Scan ${result.scan_status}`} tone={scanTone} />
            </div>
            <h1 className="analysis-title">
              <SplitText text={casefile.archetype} />
            </h1>
            <p className="analysis-copy">{casefile.narrative}</p>
            <div className="analysis-meta-row">
              <span>{createdAt}</span>
              <span>{modeLabel}</span>
              <span>{result.ai_provider}</span>
              <span>{topCategory ? `${formatCategory(topCategory[0])} ${Math.round(topCategory[1] * 100)}%` : "No category signal"}</span>
            </div>
            <div className="analysis-hero-actions">
              <Link href="/analyze" className="cta-primary btn-tactile">
                New scan <span aria-hidden="true">&rarr;</span>
              </Link>
              <Link href="/history" className="cta-secondary">
                Open history
              </Link>
            </div>
          </div>

          <SpotlightCard accent={riskTone} className="analysis-risk-card">
            <RiskDial
              score={result.risk_score}
              level={result.risk_level}
              probability={result.scam_probability}
              confidence={result.confidence.confidence}
            />
          </SpotlightCard>
        </section>

        {result.scan_status === "pending" ? (
          <div className="analysis-pending-strip" role="status" aria-live="polite">
            <RadarVisual label="Threat intelligence enrichment in progress" />
            <div>
              <strong>Threat intelligence enrichment in progress</strong>
              <p>URL reputation and domain checks are still running. This casefile refreshes automatically until the scan completes.</p>
            </div>
          </div>
        ) : null}

        {pollError ? (
          <p className="analysis-alert" role="alert">
            {pollError}
          </p>
        ) : null}

        <section className="analysis-metrics-grid" aria-label="Casefile summary metrics">
          <MetricTile
            label="Effective severity"
            value={result.risk_level}
            detail={`Risk score ${result.risk_score}/100`}
            tone={riskTone}
          />
          <MetricTile
            label="Risk estimate (uncalibrated)"
            value={<CountUp value={result.scam_probability} suffix="%" />}
            detail="Weighted risk score from heuristics/model — not a calibrated probability."
            tone="amber"
          />
          <MetricTile
            label="Heuristic confidence"
            value={<CountUp value={confidencePct} suffix="%" />}
            detail={`Low ${Math.round(result.confidence.low * 100)}% / Mid ${Math.round(result.confidence.mid * 100)}% / High ${Math.round(result.confidence.high * 100)}%`}
            tone="cyan"
          />
          <MetricTile
            label="Detection mode"
            value={modeLabel}
            detail={`${result.ai_provider} / ${result.ai_model}`}
            tone="emerald"
          />
        </section>

        <section className="analysis-result-grid">
          <div className="analysis-result-main">
            <CollapsiblePanel
              eyebrow="Observed detection evidence"
              title="Why this artifact was flagged"
              badge={`${result.reasons.length} signals`}
              tone="rose"
              defaultOpen
            >
              <div className="analysis-evidence-grid">
                <div>
                  <p className="analysis-subhead">Submitted artifact</p>
                  <pre className="analysis-excerpt">{result.input}</pre>
                </div>
                <div className="analysis-evidence-summary">
                  <div>
                    <span>Risk score</span>
                    <strong>{result.risk_score}/100</strong>
                  </div>
                  <div>
                    <span>Confidence</span>
                    <strong>{confidencePct}%</strong>
                  </div>
                  <div>
                    <span>Top category</span>
                    <strong>{topCategory ? formatCategory(topCategory[0]) : "Unknown"}</strong>
                  </div>
                  <div>
                    <span>URL artifacts</span>
                    <strong>{result.url_findings.length}</strong>
                  </div>
                </div>
              </div>

              <div className="analysis-two-col">
                <div>
                  <h3 className="analysis-subhead">Reasoning signals</h3>
                  {result.reasons.length ? (
                    <AnimatedList className="analysis-signal-list">
                      {result.reasons.map((reason) => (
                        <div key={reason} className="analysis-signal-item">
                          <span className="analysis-signal-mark" aria-hidden="true" />
                          <span>{reason}</span>
                        </div>
                      ))}
                    </AnimatedList>
                  ) : (
                    <p className="analysis-copy-sm">No reasoning signals were returned.</p>
                  )}
                </div>

                <div>
                  <h3 className="analysis-subhead">Highlighted phrases</h3>
                  {result.highlights.length ? (
                    <div className="analysis-tag-cloud">
                      {result.highlights.map((highlight) => (
                        <span key={highlight} className="analysis-tag analysis-tag-lime">
                          {highlight}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="analysis-copy-sm">No highlighted phrases were returned.</p>
                  )}

                  <h3 className="analysis-subhead analysis-subhead-spaced">Detected patterns</h3>
                  {result.patterns.length ? (
                    <div className="analysis-tag-cloud">
                      {result.patterns.map((pattern) => (
                        <span key={pattern} className="analysis-tag analysis-tag-cyan">
                          {pattern}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="analysis-copy-sm">No behavior patterns were returned.</p>
                  )}
                </div>
              </div>

              <div className="analysis-category-block">
                <h3 className="analysis-subhead">Category signals</h3>
                <div className="analysis-category-grid">
                  {Object.entries(result.categories).map(([key, value]) => (
                    <div key={key} className="analysis-category-row">
                      <div className="analysis-category-label">
                        <span>{formatCategory(key)}</span>
                        <strong>{Math.round(value * 100)}%</strong>
                      </div>
                      <div
                        className="analysis-meter"
                        role="meter"
                        aria-label={`${formatCategory(key)} score: ${Math.round(value * 100)} percent`}
                        aria-valuenow={Math.round(value * 100)}
                        aria-valuemin={0}
                        aria-valuemax={100}
                      >
                        <span style={{ width: `${Math.min(100, Math.max(0, value * 100))}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </CollapsiblePanel>

            <CollapsiblePanel
              eyebrow="Heuristic reconstruction"
              title="Threat casefile"
              badge={casefile.archetype}
              tone="cyan"
              defaultOpen
            >
              <div className="analysis-detail-grid">
                <div>
                  <span>Victim persona</span>
                  <strong>{casefile.victim_persona}</strong>
                </div>
                <div>
                  <span>Operator tactic</span>
                  <strong>{casefile.operator_tactic}</strong>
                </div>
                <div>
                  <span>Attack stage</span>
                  <strong>{casefile.attack_stage}</strong>
                </div>
                <div>
                  <span>Mutation risk</span>
                  <strong>{casefile.mutation_risk}/100</strong>
                </div>
              </div>

              <blockquote className="analysis-narrative">{casefile.narrative}</blockquote>

              <div className="analysis-two-col">
                <div>
                  <h3 className="analysis-subhead">Predicted next move</h3>
                  <p className="analysis-copy-sm">{casefile.next_move_prediction}</p>
                  <h3 className="analysis-subhead analysis-subhead-spaced">Possible outcome</h3>
                  <p className="analysis-copy-sm">{casefile.possible_outcome}</p>
                </div>
                <div>
                  <h3 className="analysis-subhead">Campaign signature</h3>
                  {casefile.campaign_signature.length ? (
                    <div className="analysis-tag-cloud">
                      {casefile.campaign_signature.map((tag) => (
                        <span key={tag} className="analysis-tag analysis-tag-violet">
                          {tag}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="analysis-copy-sm">No signature tokens were captured.</p>
                  )}
                </div>
              </div>
            </CollapsiblePanel>

            <CollapsiblePanel
              eyebrow="Interpreted pressure signals"
              title="Psychological manipulation map"
              badge={manipulation.summary ? "Scored" : undefined}
              tone="amber"
            >
              <p className="analysis-copy-sm">{manipulation.summary}</p>
              <div className="analysis-manipulation-grid">
                {manipulationKeys.map(({ key, label }) => {
                  const value = manipulation[key];
                  return (
                    <div key={key} className="analysis-manipulation-row">
                      <div className="analysis-category-label">
                        <span>{label}</span>
                        <strong>{value}/100</strong>
                      </div>
                      <div
                        className="analysis-meter"
                        role="meter"
                        aria-label={`${label} score: ${value} out of 100`}
                        aria-valuenow={value}
                        aria-valuemin={0}
                        aria-valuemax={100}
                      >
                        <span style={{ width: `${Math.min(100, Math.max(0, value))}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>

              {manipulation.pressure_points.length ? (
                <AnimatedList className="analysis-pressure-list">
                  {manipulation.pressure_points.map((point) => (
                    <div key={`${point.label}-${point.trigger}`} className="analysis-pressure-item">
                      <span>{point.label}</span>
                      <strong>{point.trigger}</strong>
                      <p>{point.meaning}</p>
                    </div>
                  ))}
                </AnimatedList>
              ) : (
                <p className="analysis-copy-sm">No pressure points were returned.</p>
              )}
            </CollapsiblePanel>

            <CollapsiblePanel
              eyebrow="Link intelligence"
              title="Domain and URL findings"
              badge={`${result.url_findings.length} artifact${result.url_findings.length === 1 ? "" : "s"}`}
              tone="amber"
              defaultOpen={result.url_findings.length > 0}
            >
              {result.url_findings.length ? (
                <AnimatedList className="analysis-url-list">
                  {result.url_findings.map((finding, index) => (
                    <div key={`${finding.url}-${index}`} className="analysis-url-card">
                      <div className="analysis-url-head">
                        <code>{finding.url}</code>
                        <span>{finding.reputation}</span>
                      </div>
                      <div className="analysis-detail-grid analysis-detail-grid-compact">
                        <div>
                          <span>Domain age</span>
                          <strong>{formatDomainAge(finding.domain_age_days)}</strong>
                        </div>
                        <div>
                          <span>Phishing similarity</span>
                          <strong>{finding.phishing_similarity}</strong>
                        </div>
                      </div>
                      {finding.notes.length ? (
                        <ul className="analysis-notes">
                          {finding.notes.map((note) => (
                            <li key={note}>{note}</li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  ))}
                </AnimatedList>
              ) : (
                <p className="analysis-copy-sm">No URL artifacts were detected in this submission.</p>
              )}
            </CollapsiblePanel>
          </div>

          <aside className="analysis-result-rail">
            <SpotlightCard accent="emerald" className="analysis-rail-card">
              <div className="analysis-rail-head">
                <div>
                  <p className="analysis-panel-eyebrow">Enrichment status</p>
                  <h2 className="analysis-panel-title">Threat feed checks</h2>
                </div>
                <StatusPill label={result.scan_status} tone={scanTone} />
              </div>
              <div className="analysis-feed-list">
                {intelEntries.map(([source, status]) => {
                  const meta = statusMeta(status);
                  return (
                    <div key={source} className="analysis-feed-row">
                      <span>{sourceLabels[source] ?? source.replace(/_/g, " ")}</span>
                      <StatusPill label={meta.label} tone={meta.tone} />
                    </div>
                  );
                })}
              </div>
              <div className="analysis-engine">
                <div>
                  <span>Detection mode</span>
                  <strong>{modeLabel}</strong>
                </div>
                <div>
                  <span>AI provider</span>
                  <strong>{result.ai_provider}</strong>
                </div>
                <div>
                  <span>AI model</span>
                  <strong>{result.ai_model}</strong>
                </div>
              </div>
            </SpotlightCard>

            <CollapsiblePanel
              eyebrow="Heuristic forecast"
              title="Impact and intervention"
              tone="rose"
              defaultOpen
            >
              <div className="analysis-impact-highlight">
                <span>Primary target</span>
                <strong>{impact.primary_target}</strong>
              </div>
              <div className="analysis-impact-grid">
                <div>
                  <span>Likely damage</span>
                  <p>{impact.likely_damage}</p>
                </div>
                <div>
                  <span>Loss window</span>
                  <p>{impact.loss_window}</p>
                </div>
              </div>
              <div className="analysis-callout analysis-callout-amber">
                <span>Intervention</span>
                <p>{impact.intervention_message}</p>
              </div>
              <div className="analysis-callout analysis-callout-cyan">
                <span>Safer alternative</span>
                <p>{impact.safe_alternative}</p>
              </div>
            </CollapsiblePanel>

            <CollapsiblePanel eyebrow="Projected attack path" title="Escalation timeline" tone="rose">
              {impact.escalation_path.length ? (
                <div className="analysis-attack-path">
                  {impact.escalation_path.map((step, index) => (
                    <div key={`${step}-${index}`} className="analysis-attack-step">
                      <span className="analysis-attack-index">{String(index + 1).padStart(2, "0")}</span>
                      <p>{step}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="analysis-copy-sm">No escalation path was returned.</p>
              )}
            </CollapsiblePanel>

            <CollapsiblePanel eyebrow="Response playbook" title="Immediate safer actions" tone="emerald" defaultOpen>
              {casefile.immediate_actions.length ? (
                <AnimatedList className="analysis-action-list">
                  {casefile.immediate_actions.map((action) => (
                    <div key={action} className="analysis-action-item">
                      <span aria-hidden="true">&rarr;</span>
                      <p>{action}</p>
                    </div>
                  ))}
                </AnimatedList>
              ) : (
                <p className="analysis-copy-sm">No immediate actions were returned.</p>
              )}
            </CollapsiblePanel>

            <SpotlightCard accent="cyan" className="analysis-rail-card">
              <p className="analysis-panel-eyebrow">Reporting brief</p>
              <h2 className="analysis-panel-title">Shareable explanation</h2>
              <p className="analysis-copy-sm mt-2">
                Generate a structured explanation for security reporting, user education, or
                incident escalation.
              </p>
              <button
                type="button"
                className="cta-primary btn-tactile analysis-full-button"
                aria-label="Generate brief"
                onClick={async () => {
                  setExplaining(true);
                  setExplanation("");
                  try {
                    const res = await fetch(`${getApiBaseUrl()}/explain`, {
                      method: "POST",
                      headers: getAuthHeaders(),
                      body: JSON.stringify({
                        text: result.input,
                        reasons: result.reasons,
                        risk_level: result.risk_level,
                        scam_probability: result.scam_probability,
                      }),
                    });
                    const data = await res.json();
                    if (!res.ok) {
                      throw new Error(data.detail || "Unable to generate explanation.");
                    }
                    setExplanation(data.explanation || "No explanation returned.");
                  } catch (err) {
                    setExplanation((err as Error).message || "Unable to generate explanation.");
                  } finally {
                    setExplaining(false);
                  }
                }}
                disabled={explaining}
              >
                {explaining ? (
                  <>
                    <span className="analysis-button-spinner" aria-hidden="true" />
                    Generating brief
                  </>
                ) : (
                  <>
                    Generate brief <span aria-hidden="true">&rarr;</span>
                  </>
                )}
              </button>
              <div className="analysis-brief" aria-live="polite">
                {explanation ? <p>{explanation}</p> : null}
              </div>
            </SpotlightCard>
          </aside>
        </section>
      </div>

      <SiteFooter />
    </div>
  );
}
