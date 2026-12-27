"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import { motion } from "motion/react";
import { SiteHeader } from "../SiteHeader";
import { EDITORIAL_EASE } from "../MotionPrimitives";

export type Tone = "lime" | "cyan" | "emerald" | "violet" | "amber" | "rose";

export function ConsoleHeader({ active }: { active: "analyze" | "results" }) {
  return <SiteHeader active={active} />;
}

export function SplitText({ text, className = "" }: { text: string; className?: string }) {
  return (
    <motion.span
      className={className}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6, ease: EDITORIAL_EASE }}
    >
      {text}
    </motion.span>
  );
}

export function SpotlightCard({
  children,
  className = "",
  accent = "lime",
}: {
  children: ReactNode;
  className?: string;
  accent?: Tone;
}) {
  return (
    <article className={`dossier-card analysis-accent-${accent} ${className}`}>
      {children}
    </article>
  );
}

export function CountUp({
  value,
  duration = 900,
  suffix = "",
}: {
  value: number;
  duration?: number;
  suffix?: string;
}) {
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setDisplay(value);
      return;
    }

    let frame = 0;
    const start = performance.now();

    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(Math.round(value * eased));
      if (progress < 1) frame = requestAnimationFrame(tick);
    };

    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value, duration]);

  return (
    <>
      {display}
      {suffix}
    </>
  );
}

export function AnimatedList({
  children,
  className = "",
  step = 55,
}: {
  children: ReactNode[];
  className?: string;
  step?: number;
}) {
  return (
    <div className={className}>
      {children.map((child, index) => (
        <div
          key={index}
          className="analysis-reveal"
          style={{ animationDelay: `${index * step}ms` }}
        >
          {child}
        </div>
      ))}
    </div>
  );
}

export function MetricTile({
  label,
  value,
  detail,
  tone = "lime",
}: {
  label: string;
  value: ReactNode;
  detail?: string;
  tone?: Tone;
}) {
  return (
    <div className={`analysis-metric analysis-accent-${tone}`}>
      <span className="analysis-metric-line" aria-hidden="true" />
      <p className="analysis-metric-label">{label}</p>
      <p className="analysis-metric-value">{value}</p>
      {detail ? <p className="analysis-metric-detail">{detail}</p> : null}
    </div>
  );
}

export function RadarVisual({ label = "Scanning threat artifact" }: { label?: string }) {
  return (
    <div className="analysis-radar" role="img" aria-label={label}>
      <span className="analysis-radar-ring analysis-radar-ring-one" />
      <span className="analysis-radar-ring analysis-radar-ring-two" />
      <span className="analysis-radar-ring analysis-radar-ring-three" />
      <span className="analysis-radar-cross analysis-radar-cross-x" />
      <span className="analysis-radar-cross analysis-radar-cross-y" />
      <span className="analysis-radar-sweep" />
      <span className="analysis-radar-core" />
    </div>
  );
}

export function AnalysisInProgress({
  title,
  message,
}: {
  title: string;
  message: string;
}) {
  return (
    <div className="analysis-loading-panel" role="status" aria-live="polite">
      <RadarVisual />
      <div>
        <p className="analysis-loading-kicker">Live inspection</p>
        <h2 className="analysis-loading-title">{title}</h2>
        <p className="analysis-loading-copy">{message}</p>
      </div>
      <div className="analysis-loading-rail" aria-hidden="true">
        <span />
      </div>
    </div>
  );
}

export function RiskDial({
  score,
  level,
  probability,
  confidence,
}: {
  score: number;
  level: string;
  probability: number;
  confidence: number;
}) {
  const clamped = Math.min(100, Math.max(0, score));
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const dash = (clamped / 100) * circumference;
  const tone = level === "High" ? "rose" : level === "Medium" ? "amber" : "emerald";

  return (
    <div
      className={`risk-dial analysis-accent-${tone}`}
      role="meter"
      aria-label="Risk score"
      aria-valuenow={clamped}
      aria-valuemin={0}
      aria-valuemax={100}
    >
      <div className="risk-dial-ring">
        <svg viewBox="0 0 140 140" aria-hidden="true">
          <circle className="risk-dial-track" cx="70" cy="70" r={radius} />
          <circle
            className="risk-dial-value"
            cx="70"
            cy="70"
            r={radius}
            strokeDasharray={`${dash} ${circumference - dash}`}
          />
        </svg>
        <div className="risk-dial-center">
          <span className="risk-dial-score">
            <CountUp value={clamped} />
          </span>
          <span className="risk-dial-caption">Risk score</span>
        </div>
      </div>
      <div className="risk-dial-side">
        <span className={`risk-severity analysis-accent-${tone}`}>{level} severity</span>
        <div className="risk-stat">
          <span>Scam estimate</span>
          <strong>
            <CountUp value={probability} suffix="%" />
          </strong>
        </div>
        <div className="risk-stat">
          <span>Heuristic confidence</span>
          <strong>
            <CountUp value={Math.round(confidence * 100)} suffix="%" />
          </strong>
        </div>
        <p className="risk-note">
          Confidence bands are heuristic and are not calibrated probability intervals.
        </p>
      </div>
    </div>
  );
}

export function CollapsiblePanel({
  eyebrow,
  title,
  badge,
  tone = "lime",
  defaultOpen = false,
  children,
}: {
  eyebrow: string;
  title: string;
  badge?: string;
  tone?: Tone;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <details
      className={`analysis-panel analysis-accent-${tone}`}
      open={open}
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="analysis-panel-summary">
        <div className="min-w-0">
          <p className="analysis-panel-eyebrow">{eyebrow}</p>
          <h2 className="analysis-panel-title">{title}</h2>
        </div>
        <div className="analysis-panel-summary-side">
          {badge ? <span className="analysis-panel-badge">{badge}</span> : null}
          <span className="analysis-panel-toggle" aria-hidden="true">
            {open ? "\u2212" : "+"}
          </span>
        </div>
      </summary>
      <div className="analysis-panel-body">{children}</div>
    </details>
  );
}

export function StatusPill({ label, tone = "cyan" }: { label: string; tone?: Tone }) {
  return <span className={`analysis-status analysis-accent-${tone}`}>{label}</span>;
}

export function EmptyState({
  title,
  description,
  actionLabel,
  href,
}: {
  title: string;
  description: string;
  actionLabel: string;
  href: string;
}) {
  return (
    <div className="analysis-empty">
      <div className="analysis-empty-mark" aria-hidden="true">
        <RadarVisual label="No analysis loaded" />
      </div>
      <p className="section-kicker">No active casefile</p>
      <h1 className="mt-4 text-3xl font-bold tracking-[-0.03em] text-paper">{title}</h1>
      <p className="mt-3 text-[15px] leading-7 text-inksoft">{description}</p>
      <Link href={href} className="cta-primary mt-8">
        {actionLabel} <span aria-hidden="true">&rarr;</span>
      </Link>
    </div>
  );
}
