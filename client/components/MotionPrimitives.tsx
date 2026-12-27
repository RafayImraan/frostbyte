"use client";

import { useEffect, useRef, type MouseEvent, type ReactNode } from "react";
import {
  MotionConfig,
  animate,
  motion,
  useInView,
  useMotionValue,
  useScroll,
  useSpring,
  useTransform,
} from "motion/react";

export const CINEMA_EASE = [0.22, 1, 0.36, 1] as const;
export const EDITORIAL_EASE = CINEMA_EASE;

export function MotionProvider({ children }: { children: ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}

export function ReadingProgress() {
  const { scrollYProgress } = useScroll();
  const scaleX = useSpring(scrollYProgress, {
    stiffness: 200,
    damping: 32,
    mass: 0.3,
  });

  return (
    <motion.div
      aria-hidden="true"
      style={{ scaleX }}
      className="fixed inset-x-0 top-0 z-50 h-[2px] origin-left bg-accent"
    />
  );
}

export function CurtainReveal({
  children,
  delay = 0,
  className = "",
}: {
  children: ReactNode;
  delay?: number;
  className?: string;
}) {
  return (
    <span className={`block overflow-hidden pb-[0.06em] ${className}`}>
      <motion.span
        className="block"
        initial={{ y: "108%", skewY: 2.5 }}
        animate={{ y: "0%", skewY: 0 }}
        transition={{ duration: 0.85, delay, ease: CINEMA_EASE }}
      >
        {children}
      </motion.span>
    </span>
  );
}

export function Reveal({
  children,
  delay = 0,
  y = 26,
  className = "",
}: {
  children: ReactNode;
  delay?: number;
  y?: number;
  className?: string;
}) {
  return (
    <motion.div
      className={className}
      initial={{ opacity: 0, y }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: "some" }}
      transition={{ duration: 0.72, delay, ease: CINEMA_EASE }}
    >
      {children}
    </motion.div>
  );
}

export function MagneticButton({
  children,
  className = "",
  strength = 0.28,
}: {
  children: ReactNode;
  className?: string;
  strength?: number;
}) {
  const mx = useMotionValue(0);
  const my = useMotionValue(0);
  const x = useSpring(mx, { stiffness: 280, damping: 18, mass: 0.35 });
  const y = useSpring(my, { stiffness: 280, damping: 18, mass: 0.35 });

  function handleMove(event: MouseEvent<HTMLDivElement>) {
    const rect = event.currentTarget.getBoundingClientRect();
    mx.set((event.clientX - rect.left - rect.width / 2) * strength);
    my.set((event.clientY - rect.top - rect.height / 2) * strength);
  }

  function handleLeave() {
    mx.set(0);
    my.set(0);
  }

  return (
    <motion.div
      onMouseMove={handleMove}
      onMouseLeave={handleLeave}
      style={{ x, y }}
      className={`inline-block ${className}`}
    >
      {children}
    </motion.div>
  );
}

export function AnimatedCounter({
  to,
  suffix = "",
  prefix = "",
}: {
  to: number;
  suffix?: string;
  prefix?: string;
}) {
  const ref = useRef<HTMLSpanElement>(null);
  const inView = useInView(ref, { once: true, amount: "some" });
  const mv = useMotionValue(0);
  const display = useTransform(mv, (v) => `${prefix}${Math.round(v)}${suffix}`);

  useEffect(() => {
    if (!inView) return;
    const controls = animate(mv, to, { duration: 1.25, ease: CINEMA_EASE });
    return () => controls.stop();
  }, [inView, mv, to]);

  return (
    <motion.span ref={ref} className="tabular-nums">
      {display}
    </motion.span>
  );
}

export function RiskGaugeArc({
  value,
  level,
  size = 128,
}: {
  value: number;
  level: string;
  size?: number;
}) {
  const clamped = Math.max(0, Math.min(100, value));
  const stroke = 9;
  const r = (size - stroke) / 2;
  const cy = size / 2;
  const arcLen = Math.PI * r;
  const color =
    level === "High" ? "#FF3B1F" : level === "Medium" ? "#F5A524" : "#2DD47E";

  return (
    <div
      className="relative flex flex-col items-center justify-center"
      style={{ width: size, height: size * 0.62 }}
      aria-label={`Risk score ${clamped} out of 100`}
    >
      <svg
        width={size}
        height={size * 0.62}
        viewBox={`0 0 ${size} ${size * 0.62}`}
        className="overflow-visible"
        aria-hidden="true"
      >
        <path
          d={`M ${stroke / 2} ${cy} A ${r} ${r} 0 0 1 ${size - stroke / 2} ${cy}`}
          fill="none"
          stroke="rgba(244, 241, 234, 0.14)"
          strokeWidth={stroke}
          strokeLinecap="round"
        />
        <motion.path
          d={`M ${stroke / 2} ${cy} A ${r} ${r} 0 0 1 ${size - stroke / 2} ${cy}`}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={arcLen}
          initial={{ strokeDashoffset: arcLen }}
          animate={{ strokeDashoffset: arcLen * (1 - clamped / 100) }}
          transition={{ duration: 0.95, ease: CINEMA_EASE, delay: 0.08 }}
        />
      </svg>
      <div className="absolute bottom-0 flex flex-col items-center leading-none">
        <span className="font-mono text-2xl font-bold tabular-nums text-paper">
          <AnimatedCounter to={clamped} suffix="%" />
        </span>
      </div>
    </div>
  );
}

/** High-voltage vermilion ticker strip */
const TICKER_WORDS = [
  "OTP TRAPS",
  "FAKE LINKS",
  "BRAND CLONES",
  "URGENCY BAIT",
  "URDU · ENGLISH · ARABIC · HINDI",
  "LIVE PHISH FEEDS",
  "WALLET DRAINS",
  "HOMOGLYPHS",
];

export function ScamMarquee() {
  const repeated = [...TICKER_WORDS, ...TICKER_WORDS];
  return (
    <div
      className="relative overflow-hidden bg-accent py-4 text-ink"
      aria-label="Threat signals covered"
    >
      <div className="marquee-track flex items-center gap-10">
        {repeated.map((item, idx) => (
          <span
            key={`${item}-${idx}`}
            className="inline-flex shrink-0 items-center gap-10 whitespace-nowrap font-mono text-[13px] font-bold uppercase tracking-[0.16em]"
          >
            <span>{item}</span>
            <span className="font-serif text-lg italic leading-none">&lowast;</span>
          </span>
        ))}
      </div>
    </div>
  );
}

/** Scroll-linked opposing kinetic typography divider */
export function ScrollWordStrip() {
  const ref = useRef<HTMLDivElement>(null);
  const { scrollYProgress } = useScroll({
    target: ref,
    offset: ["start end", "end start"],
  });

  const xLeft = useTransform(scrollYProgress, [0, 1], ["-6%", "6%"]);
  const xRight = useTransform(scrollYProgress, [0, 1], ["6%", "-6%"]);

  return (
    <div
      ref={ref}
      aria-hidden="true"
      className="overflow-hidden border-y border-darkline bg-ink py-10 sm:py-14 select-none"
    >
      <motion.p
        style={{ x: xLeft }}
        className="whitespace-nowrap font-display text-[clamp(3rem,10vw,8.5rem)] font-extrabold uppercase leading-[0.88] tracking-[-0.05em] text-paper/95"
      >
        Intercept &middot; <span className="font-serif font-normal italic text-accent">Dissect</span> &middot; Intercept &middot;{" "}
        <span className="font-serif font-normal italic text-accent">Dissect</span>
      </motion.p>
      <motion.p
        style={{ x: xRight }}
        className="mt-2 whitespace-nowrap font-display text-[clamp(3rem,10vw,8.5rem)] font-extrabold uppercase leading-[0.88] tracking-[-0.05em] text-transparent"
      >
        <span
          style={{
            WebkitTextStroke: "1.5px rgba(244, 241, 234, 0.28)",
          }}
        >
          Zero Blindspot &middot; Live Shield &middot; Zero Blindspot &middot; Live Shield
        </span>
      </motion.p>
    </div>
  );
}
