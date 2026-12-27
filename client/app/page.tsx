"use client";

import Link from "next/link";
import { motion } from "motion/react";
import { ArrowRight, ArrowUpRight } from "lucide-react";
import { SiteHeader } from "../components/SiteHeader";
import { SiteFooter } from "../components/SiteFooter";
import { SignalFieldCanvas } from "../components/SignalFieldCanvas";
import { LiveInspector } from "../components/LiveInspector";
import { ForensicAnatomy } from "../components/ForensicAnatomy";
import {
  DomainRadarViz,
  SignalWaveViz,
  VerdictStampViz,
} from "../components/ThreatVisualizers";
import {
  AnimatedCounter,
  CINEMA_EASE,
  CurtainReveal,
  MagneticButton,
  ReadingProgress,
  Reveal,
  ScamMarquee,
  ScrollWordStrip,
} from "../components/MotionPrimitives";

const ENGINE_MODULES = [
  {
    num: "01",
    title: "Pressure signals",
    tag: "5 languages",
    viz: SignalWaveViz,
  },
  {
    num: "02",
    title: "Link forensics",
    tag: "Live feeds",
    viz: DomainRadarViz,
  },
  {
    num: "03",
    title: "Instant verdict",
    tag: "Plain proof",
    viz: VerdictStampViz,
  },
];

export default function HomePage() {
  return (
    <div className="min-h-screen bg-ink text-paper">
      <ReadingProgress />
      <SiteHeader active="home" />

      {/* 01 · FULL-BLEED INTERACTIVE CANVAS HERO */}
      <section className="relative overflow-x-clip border-b border-darkline bg-ink">
        <div className="pointer-events-none absolute inset-0">
          <SignalFieldCanvas />
        </div>

        <div className="relative z-10 mx-auto grid min-h-[calc(100vh-66px)] max-w-[80rem] gap-12 px-5 py-14 sm:px-8 lg:grid-cols-[1.08fr_0.92fr] lg:items-center lg:gap-14 lg:py-20">
          <div>
            <h1 className="text-[clamp(3.6rem,8.4vw,7.4rem)] font-extrabold leading-[0.88] tracking-[-0.055em] text-paper">
              <CurtainReveal delay={0.04}>Stop scams.</CurtainReveal>
              <CurtainReveal delay={0.14}>
                <span className="font-serif font-normal italic tracking-[-0.02em] text-accent">
                  Not guesses.
                </span>
              </CurtainReveal>
            </h1>

            <motion.p
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.7, delay: 0.28, ease: CINEMA_EASE }}
              className="mt-7 max-w-md text-[18px] leading-7 text-inksoft"
            >
              Paste any message or link. See the trap in seconds.
            </motion.p>

            <motion.div
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.7, delay: 0.38, ease: CINEMA_EASE }}
              className="mt-9 flex flex-wrap items-center gap-4"
            >
              <MagneticButton>
                <Link
                  href="/analyze"
                  className="btn-shutter inline-flex items-center gap-2 rounded-full bg-accent px-8 py-4 text-[15px] font-bold text-white shadow-signal transition-colors hover:bg-accentdark"
                >
                  Open analyzer
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
              </MagneticButton>
              <a
                href="#dissect"
                className="inline-flex items-center gap-1.5 rounded-full border border-darklinestrong px-7 py-4 text-[15px] font-semibold text-paper transition-colors hover:border-paper hover:bg-paper/5"
              >
                See a trap
              </a>
            </motion.div>

            {/* Minimal stats strip */}
            <motion.dl
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.7, delay: 0.48, ease: CINEMA_EASE }}
              className="mt-14 flex max-w-md flex-wrap items-center gap-8 border-t border-darkline pt-6"
            >
              <div>
                <dd className="font-mono text-3xl font-bold leading-none text-paper">
                  <AnimatedCounter to={600} suffix="+" />
                </dd>
                <dt className="mt-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-inkmuted">
                  Patterns
                </dt>
              </div>
              <span className="h-8 w-px bg-darkline" aria-hidden="true" />
              <div>
                <dd className="font-mono text-3xl font-bold leading-none text-paper">
                  <AnimatedCounter to={5} />
                </dd>
                <dt className="mt-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-inkmuted">
                  Languages
                </dt>
              </div>
              <span className="h-8 w-px bg-darkline" aria-hidden="true" />
              <div>
                <dd className="flex items-center gap-2 font-mono text-3xl font-bold leading-none text-paper">
                  <span className="h-2.5 w-2.5 rounded-full bg-ok" aria-hidden="true" />
                  Live
                </dd>
                <dt className="mt-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-inkmuted">
                  Feeds
                </dt>
              </div>
            </motion.dl>
          </div>

          <LiveInspector />
        </div>
      </section>

      {/* 02 · HIGH-VOLTAGE VERMILION TICKER */}
      <ScamMarquee />

      {/* 03 · FULL-BLEED RAZOR PAPER INTERACTIVE STAGE */}
      <section id="dissect" className="relative bg-paper text-ink">
        <div
          aria-hidden="true"
          className="paper-grid pointer-events-none absolute inset-0 opacity-65"
        />
        <div className="relative mx-auto max-w-[80rem] px-5 py-24 sm:px-8 lg:py-32">
          <Reveal>
            <div className="mb-12 flex flex-wrap items-end justify-between gap-4 border-b border-line pb-6">
              <h2 className="text-[clamp(2.4rem,5.4vw,4.5rem)] font-extrabold leading-[0.94] tracking-[-0.045em] text-ink">
                Click the{" "}
                <span className="font-serif font-normal italic text-accent">trap.</span>
              </h2>
              <span className="font-mono text-[11px] font-bold uppercase tracking-[0.16em] text-inkmuted">
                Exhibit 01 &middot; Live Dissection
              </span>
            </div>
          </Reveal>

          <Reveal delay={0.1}>
            <ForensicAnatomy />
          </Reveal>
        </div>
      </section>

      {/* 04 · SCROLL-LINKED KINETIC TYPOGRAPHY */}
      <ScrollWordStrip />

      {/* 05 · MOTION-GRAPHIC ENGINE MODULES */}
      <section className="mx-auto max-w-[80rem] px-5 py-24 sm:px-8 lg:py-28">
        <Reveal>
          <div className="flex flex-wrap items-end justify-between gap-4">
            <h2 className="text-[clamp(2.2rem,5vw,4.2rem)] font-extrabold leading-[0.95] tracking-[-0.045em] text-paper">
              How it{" "}
              <span className="font-serif font-normal italic text-accent">catches it.</span>
            </h2>
            <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-inkmuted">
              3-stage pipeline
            </span>
          </div>
        </Reveal>

        <div className="mt-14 grid gap-6 md:grid-cols-3">
          {ENGINE_MODULES.map((mod, idx) => {
            const Viz = mod.viz;
            return (
              <Reveal key={mod.num} delay={idx * 0.1}>
                <motion.div
                  whileHover={{ y: -6 }}
                  transition={{ type: "spring", stiffness: 320, damping: 24 }}
                  className="group rounded-[1.4rem] border border-darkline bg-inksurface p-5 transition-colors hover:border-accent/50"
                >
                  <Viz />
                  <div className="mt-5 flex items-baseline justify-between gap-2">
                    <h3 className="text-xl font-bold tracking-[-0.025em] text-paper">
                      {mod.title}
                    </h3>
                    <span className="font-mono text-[11px] font-bold text-accent">
                      {mod.num}
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-[10.5px] uppercase tracking-[0.14em] text-inkmuted">
                    {mod.tag}
                  </p>
                </motion.div>
              </Reveal>
            );
          })}
        </div>
      </section>

      {/* 06 · FULL-BLEED VERMILION POSTER CTA */}
      <section className="relative overflow-hidden bg-accent text-ink">
        <div className="mx-auto flex max-w-[80rem] flex-col items-start justify-between gap-10 px-5 py-20 sm:px-8 lg:flex-row lg:items-end lg:py-28">
          <Reveal>
            <h2 className="max-w-3xl text-[clamp(3rem,7.8vw,6.8rem)] font-extrabold leading-[0.88] tracking-[-0.055em] text-ink">
              Check before
              <br />
              you{" "}
              <span className="font-serif font-normal italic text-paper">click.</span>
            </h2>
          </Reveal>

          <Reveal delay={0.12}>
            <MagneticButton strength={0.32}>
              <Link
                href="/analyze"
                className="btn-shutter inline-flex items-center gap-3 rounded-full bg-ink px-9 py-5 text-[16px] font-bold text-paper transition-transform hover:scale-[1.03]"
              >
                Launch scanner
                <ArrowUpRight className="h-5 w-5" aria-hidden="true" />
              </Link>
            </MagneticButton>
          </Reveal>
        </div>
      </section>

      <SiteFooter />
    </div>
  );
}
