"use client";

import { useEffect } from "react";
import Link from "next/link";
import { SiteHeader } from "../components/SiteHeader";
import { SiteFooter } from "../components/SiteFooter";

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
    <div className="flex min-h-screen flex-col bg-ink text-paper">
      <SiteHeader active="home" />
      <section className="mx-auto flex w-full max-w-[80rem] flex-1 items-center px-5 py-16 sm:px-8">
        <div className="w-full rounded-[2rem] border border-darkline bg-inksurface px-6 py-20 text-center sm:px-10">
          <span className="font-mono text-[11px] font-bold uppercase tracking-[0.18em] text-accent">
            Error
          </span>
          <h1 className="mt-4 text-[clamp(2.4rem,5vw,4rem)] font-extrabold tracking-[-0.04em] text-paper">
            Something{" "}
            <span className="font-serif font-normal italic text-accent">broke.</span>
          </h1>
          <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
            <button type="button" onClick={reset} className="cta-primary btn-shutter">
              Retry
            </button>
            <Link href="/" className="cta-secondary">
              Home
            </Link>
          </div>
        </div>
      </section>
      <SiteFooter />
    </div>
  );
}
