"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { CINEMA_EASE } from "./MotionPrimitives";

interface Clue {
  id: string;
  code: string;
  label: string;
  phrase: string;
  weight: number;
  note: string;
}

const CLUES: Clue[] = [
  {
    id: "brand",
    code: "01",
    label: "Fake authority",
    phrase: "Easypaisa helpline",
    weight: 28,
    note: "Borrowed wallet name to bypass distrust.",
  },
  {
    id: "panic",
    code: "02",
    label: "Fear trigger",
    phrase: "account band hone wala hai",
    weight: 24,
    note: "Roman Urdu threat forcing instant reaction.",
  },
  {
    id: "otp",
    code: "03",
    label: "OTP grab",
    phrase: "code bata dein",
    weight: 36,
    note: "Direct takeover attempt via one-time code.",
  },
  {
    id: "url",
    code: "04",
    label: "Clone domain",
    phrase: "securepaypal.xyz/login",
    weight: 31,
    note: "Brand stuffed onto unrelated .xyz host.",
  },
];

export function ForensicAnatomy() {
  const [selectedId, setSelectedId] = useState<string>(CLUES[0].id);
  const active = CLUES.find((c) => c.id === selectedId) ?? CLUES[0];

  return (
    <div className="grid gap-10 lg:grid-cols-[1.2fr_0.8fr] lg:items-center">
      {/* Left: Poster-scale interactive SMS */}
      <div>
        <p className="font-serif text-[clamp(1.75rem,3.6vw,2.9rem)] leading-[1.34] tracking-[-0.015em] text-ink">
          &ldquo;Main{" "}
          <Trap clue={CLUES[0]} active={selectedId === CLUES[0].id} onPick={setSelectedId} /> se
          bol raha hoon. Aapka{" "}
          <Trap clue={CLUES[1]} active={selectedId === CLUES[1].id} onPick={setSelectedId} />.{" "}
          <Trap clue={CLUES[2]} active={selectedId === CLUES[2].id} onPick={setSelectedId} /> warna
          verify:{" "}
          <Trap clue={CLUES[3]} active={selectedId === CLUES[3].id} onPick={setSelectedId} mono />
          &rdquo;
        </p>

        {/* Mechanical index buttons */}
        <div className="mt-8 flex flex-wrap gap-2" role="tablist" aria-label="Scam traps">
          {CLUES.map((clue) => {
            const on = clue.id === selectedId;
            return (
              <button
                key={clue.id}
                type="button"
                role="tab"
                aria-selected={on}
                onClick={() => setSelectedId(clue.id)}
                className="relative rounded-full px-4 py-2 font-mono text-[11px] font-bold uppercase tracking-[0.12em]"
              >
                {on ? (
                  <motion.span
                    layoutId="trap-active-pill"
                    className="absolute inset-0 rounded-full bg-ink"
                    transition={{ type: "spring", stiffness: 440, damping: 32 }}
                  />
                ) : (
                  <span className="absolute inset-0 rounded-full border border-linestrong bg-transparent" />
                )}
                <span className={`relative z-10 ${on ? "text-paper" : "text-ink/70 hover:text-ink"}`}>
                  {clue.code} &middot; {clue.label}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Right: High-contrast verdict readout */}
      <div className="relative overflow-hidden rounded-[1.5rem] bg-ink p-7 text-paper shadow-paper sm:p-9">
        <AnimatePresence mode="wait">
          <motion.div
            key={active.id}
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -12 }}
            transition={{ duration: 0.32, ease: CINEMA_EASE }}
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-accent">
                  Signal {active.code}
                </p>
                <h3 className="mt-2 text-2xl font-extrabold tracking-[-0.03em] text-paper">
                  {active.label}
                </h3>
              </div>
              <span className="font-mono text-4xl font-bold leading-none text-accent">
                +{active.weight}
              </span>
            </div>

            <div className="mt-6 h-1.5 overflow-hidden rounded-full bg-paper/10">
              <motion.div
                className="h-full rounded-full bg-accent"
                initial={{ width: 0 }}
                animate={{ width: `${Math.min(100, active.weight * 2.5)}%` }}
                transition={{ duration: 0.65, ease: CINEMA_EASE }}
              />
            </div>

            <p className="mt-6 font-mono text-[13px] text-paper/90">
              &ldquo;{active.phrase}&rdquo;
            </p>
            <p className="mt-2.5 text-[15px] leading-6 text-inksoft">{active.note}</p>
          </motion.div>
        </AnimatePresence>
      </div>
    </div>
  );
}

function Trap({
  clue,
  active,
  onPick,
  mono = false,
}: {
  clue: Clue;
  active: boolean;
  onPick: (id: string) => void;
  mono?: boolean;
}) {
  return (
    <motion.button
      type="button"
      onClick={() => onPick(clue.id)}
      whileTap={{ scale: 0.97 }}
      className={`inline cursor-pointer rounded-md px-1.5 py-0.5 transition-colors ${
        mono ? "font-mono text-[0.58em] align-baseline tracking-tight" : ""
      } ${
        active
          ? "bg-accent text-white"
          : "bg-accent/15 text-accent underline decoration-accent/50 decoration-2 underline-offset-4 hover:bg-accent/25"
      }`}
    >
      {clue.phrase}
    </motion.button>
  );
}
