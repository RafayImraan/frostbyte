"use client";

import { motion } from "motion/react";

const BAR_HEIGHTS = [24, 52, 34, 78, 92, 46, 68, 84, 38, 60, 44, 72];

/** 01 — Animated pressure-signal waveform */
export function SignalWaveViz() {
  return (
    <div
      className="flex h-32 items-end justify-between gap-1.5 rounded-xl border border-darkline bg-ink px-4 pb-4 pt-6"
      aria-hidden="true"
    >
      {BAR_HEIGHTS.map((h, i) => (
        <motion.span
          key={i}
          className={`block flex-1 rounded-full ${
            i === 4 || i === 7 ? "bg-accent" : "bg-paper/25"
          }`}
          animate={{
            height: [`${Math.max(18, h * 0.45)}%`, `${h}%`, `${Math.max(22, h * 0.55)}%`],
          }}
          transition={{
            duration: 1.4 + (i % 4) * 0.28,
            repeat: Infinity,
            ease: "easeInOut",
            delay: i * 0.08,
          }}
        />
      ))}
    </div>
  );
}

/** 02 — Precision rotating URL crosshair radar */
export function DomainRadarViz() {
  return (
    <div
      className="relative flex h-32 items-center justify-center overflow-hidden rounded-xl border border-darkline bg-ink"
      aria-hidden="true"
    >
      <div className="relative h-24 w-24">
        <span className="absolute inset-0 rounded-full border border-paper/15" />
        <span className="absolute inset-4 rounded-full border border-paper/15" />
        <span className="absolute inset-x-0 top-1/2 h-px bg-paper/10" />
        <span className="absolute inset-y-0 left-1/2 w-px bg-paper/10" />
        <motion.span
          animate={{ rotate: 360 }}
          transition={{ duration: 3.4, repeat: Infinity, ease: "linear" }}
          className="absolute inset-0 rounded-full"
          style={{
            background:
              "conic-gradient(from 0deg, transparent 0deg, transparent 270deg, rgba(255,59,31,0.55) 360deg)",
          }}
        />
        <motion.span
          animate={{ scale: [1, 1.5, 1], opacity: [0.95, 0.35, 0.95] }}
          transition={{ duration: 1.9, repeat: Infinity, ease: "easeInOut" }}
          className="absolute right-4 top-5 h-2 w-2 rounded-full bg-accent"
        />
        <span className="absolute inset-0 m-auto h-1.5 w-1.5 rounded-full bg-paper" />
      </div>
      <span className="absolute bottom-2.5 right-3 font-mono text-[10px] tracking-[0.12em] text-accent">
        .xyz // HIT
      </span>
    </div>
  );
}

/** 03 — Tactile verdict seal stamp */
export function VerdictStampViz() {
  return (
    <div
      className="relative flex h-32 flex-col items-center justify-center overflow-hidden rounded-xl border border-darkline bg-ink p-4"
      aria-hidden="true"
    >
      <motion.div
        animate={{ scale: [1, 1.04, 1], rotate: [-4, -2, -4] }}
        transition={{ duration: 2.8, repeat: Infinity, ease: "easeInOut" }}
        className="rounded-lg border-2 border-accent px-5 py-2 text-center"
      >
        <p className="font-mono text-[10px] font-bold uppercase tracking-[0.2em] text-accent">
          Flagged
        </p>
        <p className="font-mono text-2xl font-bold leading-none text-paper">
          89%
        </p>
      </motion.div>
      <span className="mt-2.5 font-mono text-[9.5px] uppercase tracking-[0.14em] text-inksoft">
        Clear reason &middot; 1 action
      </span>
    </div>
  );
}
