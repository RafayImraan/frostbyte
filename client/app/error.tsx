"use client";

import { useEffect } from "react";
import Link from "next/link";

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <div className="px-6 py-8 md:px-14 lg:px-20 xl:px-24">
      <header className="flex items-center justify-between gap-4 border-b border-slate-800/80 pb-6">
        <div className="flex items-center gap-3">
          <div className="brand-mark">
            <span className="brand-mark-core" />
            <span className="brand-mark-ring brand-mark-ring-one" />
            <span className="brand-mark-ring brand-mark-ring-two" />
          </div>
          <div>
            <p className="text-lg font-display text-white">CyberShield</p>
            <p className="text-xs tracking-[0.18em] uppercase text-slate-500">Scam Defense Platform</p>
          </div>
        </div>
      </header>

      <section className="relative mt-12 overflow-hidden rounded-[2.5rem] border border-slate-800/80 bg-[linear-gradient(180deg,rgba(6,11,22,0.94),rgba(2,6,14,0.98))] px-6 py-20 md:px-8 md:py-24 xl:px-10">
        <div className="hero-orb hero-orb-left" />
        <div className="hero-orb hero-orb-right" />

        <div className="relative z-10 mx-auto max-w-2xl text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-rose-400/20 bg-rose-400/10 px-4 py-2 text-[11px] uppercase tracking-[0.24em] text-rose-200">
            System Error
          </div>

          <h1 className="mt-8 text-4xl font-display font-bold text-white md:text-5xl">
            Something went wrong
          </h1>
          <p className="mt-4 max-w-lg mx-auto text-sm leading-7 text-slate-300">
            The analysis pipeline encountered an unexpected condition. This may be a transient
            issue with the threat intelligence layer or API connectivity.
          </p>

          <div className="mt-10 flex flex-col items-center gap-4 sm:flex-row sm:justify-center">
            <button
              onClick={reset}
              className="rounded-full bg-white px-6 py-3 font-semibold text-slate-950 transition hover:bg-slate-200"
            >
              Retry
            </button>
            <Link
              href="/"
              className="rounded-full border border-slate-700 px-6 py-3 text-slate-200 transition hover:border-slate-500 hover:bg-slate-900/60"
            >
              Return to Base
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
