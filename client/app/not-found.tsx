import Link from "next/link";
import { SiteHeader } from "../components/SiteHeader";
import { SiteFooter } from "../components/SiteFooter";

export default function NotFound() {
  return (
    <div className="flex min-h-screen flex-col bg-ink text-paper">
      <SiteHeader active="home" />
      <section className="mx-auto flex w-full max-w-[80rem] flex-1 items-center px-5 py-16 sm:px-8">
        <div className="w-full rounded-[2rem] border border-darkline bg-inksurface px-6 py-20 text-center sm:px-10">
          <p className="font-serif text-[clamp(5rem,12vw,9rem)] leading-none text-accent">404</p>
          <h1 className="mt-2 text-2xl font-bold tracking-[-0.02em] text-paper">
            Page not found.
          </h1>
          <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
            <Link href="/" className="cta-primary btn-shutter">
              Home
            </Link>
            <Link href="/analyze" className="cta-secondary">
              Scan
            </Link>
          </div>
        </div>
      </section>
      <SiteFooter />
    </div>
  );
}
