"use client";

import Link from "next/link";
import { useState, type FormEvent, type MouseEvent } from "react";
import { AnimatePresence, motion, useMotionValue, useSpring } from "motion/react";
import { ArrowRight, Check, RotateCcw } from "lucide-react";
import { analyzeMessage, type AnalysisResult } from "../lib/api";
import { CINEMA_EASE, RiskGaugeArc } from "./MotionPrimitives";

const SAMPLES = [
  {
    id: "otp",
    label: "OTP",
    text: "Assalam-o-Alaikum, main Easypaisa helpline se bol raha hoon. Aapka account band hone wala hai. Mobile par anay wala code bata dein.",
  },
  {
    id: "link",
    label: "Link",
    text: "Parcel held at customs. Pay fee now: https://securepaypal.xyz/login — expires today.",
  },
  {
    id: "safe",
    label: "Safe",
    text: "Attaching yesterday's notes. See you at 10 tomorrow in the main office.",
  },
] as const;

function verdictTone(level: string) {
  if (level === "High") return "border-accent/45 bg-accentsoft text-accent";
  if (level === "Medium") return "border-warn/45 bg-warnsoft text-warn";
  return "border-ok/45 bg-oksoft text-ok";
}

export function LiveInspector() {
  const [input, setInput] = useState<string>(SAMPLES[0].text);
  const [activeId, setActiveId] = useState<string>(SAMPLES[0].id);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [status, setStatus] = useState<"idle" | "loading" | "error">("idle");

  // Subtle 3D hardware tilt
  const rxRaw = useMotionValue(0);
  const ryRaw = useMotionValue(0);
  const rotateX = useSpring(rxRaw, { stiffness: 180, damping: 20 });
  const rotateY = useSpring(ryRaw, { stiffness: 180, damping: 20 });

  function onTilt(event: MouseEvent<HTMLDivElement>) {
    const rect = event.currentTarget.getBoundingClientRect();
    const px = (event.clientX - rect.left) / rect.width - 0.5;
    const py = (event.clientY - rect.top) / rect.height - 0.5;
    ryRaw.set(px * 7);
    rxRaw.set(-py * 7);
  }

  function resetTilt() {
    rxRaw.set(0);
    ryRaw.set(0);
  }

  async function runCheck(event: FormEvent) {
    event.preventDefault();
    const message = input.trim();
    if (!message) return;
    setStatus("loading");
    setResult(null);
    try {
      const data = await analyzeMessage(message, false);
      setResult(data);
      setStatus("idle");
    } catch {
      setStatus("error");
    }
  }

  return (
    <div style={{ perspective: 1400 }}>
      <motion.div
        onMouseMove={onTilt}
        onMouseLeave={resetTilt}
        style={{ rotateX, rotateY, transformStyle: "preserve-3d" }}
        initial={{ opacity: 0, y: 36, scale: 0.96 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.9, delay: 0.2, ease: CINEMA_EASE }}
        className="relative"
      >
        <form
          onSubmit={runCheck}
          className="relative overflow-hidden rounded-[1.5rem] border border-darklinestrong bg-inksurface p-5 shadow-instrument sm:p-6"
        >
          {/* Instrument header bar */}
          <div className="flex items-center justify-between border-b border-darkline pb-4">
            <div className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-accent" aria-hidden="true" />
              <span className="font-mono text-[11px] font-bold uppercase tracking-[0.16em] text-paper">
                Live Scanner
              </span>
            </div>

            <div className="flex items-center gap-1" role="group" aria-label="Sample presets">
              {SAMPLES.map((sample) => {
                const active = activeId === sample.id && input === sample.text;
                return (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => {
                      setActiveId(sample.id);
                      setInput(sample.text);
                      setResult(null);
                      setStatus("idle");
                    }}
                    className="relative rounded-full px-3 py-1 font-mono text-[10.5px] font-bold uppercase tracking-[0.1em]"
                  >
                    {active && (
                      <motion.span
                        layoutId="scanner-tab-pill"
                        className="absolute inset-0 rounded-full bg-paper"
                        transition={{ type: "spring", stiffness: 460, damping: 32 }}
                      />
                    )}
                    <span
                      className={`relative z-10 transition-colors ${
                        active ? "text-ink" : "text-inksoft hover:text-paper"
                      }`}
                    >
                      {sample.label}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Scan textarea */}
          <div className="relative mt-4 overflow-hidden rounded-xl border border-darkline bg-ink transition-colors focus-within:border-accent">
            <label htmlFor="hero-scan-input" className="sr-only">
              Message or URL to scan
            </label>
            <textarea
              id="hero-scan-input"
              value={input}
              onChange={(event) => {
                setInput(event.target.value);
                setActiveId("");
              }}
              rows={4}
              className="relative z-10 w-full resize-none bg-transparent px-4 py-3.5 text-[14.5px] leading-6 text-paper outline-none placeholder:text-inkmuted"
              placeholder="Paste suspicious text or link…"
            />

            <AnimatePresence>
              {status === "loading" && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  className="pointer-events-none absolute inset-0 z-20 overflow-hidden bg-ink/35"
                  aria-hidden="true"
                >
                  <motion.div
                    initial={{ y: "-15%" }}
                    animate={{ y: "120%" }}
                    transition={{ duration: 0.95, repeat: Infinity, ease: "easeInOut" }}
                    className="h-14 w-full bg-gradient-to-b from-transparent via-accent/35 to-accent/10"
                    style={{ borderBottom: "2px solid #FF3B1F" }}
                  />
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          {/* Trigger */}
          <motion.button
            type="submit"
            disabled={status === "loading" || !input.trim()}
            whileTap={{ scale: 0.985 }}
            className="btn-shutter mt-3.5 flex w-full items-center justify-center gap-2 rounded-full bg-accent px-5 py-3.5 font-mono text-[12.5px] font-bold uppercase tracking-[0.14em] text-white shadow-signal transition-colors hover:bg-accentdark disabled:opacity-50"
          >
            {status === "loading" ? (
              <>
                <span className="h-4 w-4 animate-spin rounded-full border-2 border-white border-r-transparent" />
                Scanning
              </>
            ) : (
              <>
                Run scan
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </>
            )}
          </motion.button>

          {/* Output */}
          <AnimatePresence mode="wait">
            {status === "error" && (
              <motion.p
                key="error"
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                className="overflow-hidden"
              >
                <span className="mt-3.5 block rounded-xl border border-warn/35 bg-warnsoft px-3.5 py-2.5 font-mono text-[11.5px] text-warn">
                  API offline &mdash;{" "}
                  <Link href="/analyze" className="underline">
                    open full analyzer
                  </Link>
                </span>
              </motion.p>
            )}

            {result && status !== "loading" && (
              <motion.div
                key="result"
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.4, ease: CINEMA_EASE }}
                className="overflow-hidden"
                aria-live="polite"
              >
                <div className="mt-4 rounded-xl border border-darkline bg-ink p-4">
                  <div className="flex items-center justify-between gap-4 border-b border-darkline pb-3">
                    <span
                      className={`inline-flex rounded-full border px-3 py-1 font-mono text-[11px] font-bold uppercase tracking-[0.1em] ${verdictTone(
                        result.risk_level
                      )}`}
                    >
                      {result.risk_level} risk
                    </span>
                    <RiskGaugeArc value={result.scam_probability} level={result.risk_level} size={112} />
                  </div>

                  {result.reasons.length > 0 && (
                    <ul className="mt-3 space-y-1.5 text-[12.5px] leading-5 text-paper/85">
                      {result.reasons.slice(0, 3).map((reason, idx) => (
                        <motion.li
                          key={`${reason}-${idx}`}
                          initial={{ opacity: 0, x: -6 }}
                          animate={{ opacity: 1, x: 0 }}
                          transition={{ delay: idx * 0.06 }}
                          className="flex items-start gap-2"
                        >
                          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden="true" />
                          <span>{reason}</span>
                        </motion.li>
                      ))}
                    </ul>
                  )}

                  <div className="mt-3 flex items-center justify-between border-t border-darkline pt-2.5 font-mono text-[10.5px] uppercase tracking-[0.1em]">
                    <Link href="/analyze" className="text-accent hover:underline">
                      Full report &rarr;
                    </Link>
                    <button
                      type="button"
                      onClick={() => {
                        setResult(null);
                        setStatus("idle");
                      }}
                      className="inline-flex items-center gap-1 text-inkmuted hover:text-paper"
                    >
                      <RotateCcw className="h-3 w-3" aria-hidden="true" />
                      Clear
                    </button>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </form>
      </motion.div>
    </div>
  );
}
