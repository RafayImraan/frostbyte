import Link from "next/link";
import { Logo } from "../components/Logo";

export default function NotFound() {
  return (
    <div className="px-6 py-8 md:px-14 lg:px-20 xl:px-24">
      <header className="flex items-center justify-between gap-4 border-b border-slate-800/80 pb-6">
        <Logo />
      </header>

      <section className="relative mt-12 overflow-hidden rounded-[2.5rem] border border-slate-800/80 bg-[linear-gradient(180deg,rgba(6,11,22,0.94),rgba(2,6,14,0.98))] px-6 py-20 md:px-8 md:py-24 xl:px-10">
        <div className="hero-orb hero-orb-left" />
        <div className="hero-orb hero-orb-right" />

        <div className="relative z-10 mx-auto max-w-2xl text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-amber-400/20 bg-amber-400/10 px-4 py-2 text-[11px] uppercase tracking-[0.24em] text-amber-200">
            Navigation Error
          </div>

          <h1 className="mt-8 text-6xl font-display font-bold text-white md:text-8xl">404</h1>
          <p className="mt-4 text-xl font-display text-white">Sector not found</p>
          <p className="mt-4 max-w-lg mx-auto text-sm leading-7 text-slate-300">
            The page you are looking for does not exist, has been moved, or the link is invalid.
            This route does not match any known analysis endpoint or platform page.
          </p>

          <div className="mt-10 flex flex-col items-center gap-4 sm:flex-row sm:justify-center">
            <Link
              href="/"
              className="rounded-full bg-white px-6 py-3 font-semibold text-slate-950 transition hover:bg-slate-200"
            >
              Return to Base
            </Link>
            <Link
              href="/analyze"
              className="rounded-full border border-slate-700 px-6 py-3 text-slate-200 transition hover:border-slate-500 hover:bg-slate-900/60"
            >
              Open Analyzer
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
