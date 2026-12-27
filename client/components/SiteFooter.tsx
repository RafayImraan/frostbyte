import Link from "next/link";
import { Logo } from "./Logo";

export function SiteFooter() {
  return (
    <footer className="border-t border-darkline bg-ink">
      <div className="mx-auto flex max-w-[80rem] flex-col gap-6 px-5 py-10 sm:flex-row sm:items-center sm:justify-between sm:px-8">
        <div className="flex flex-wrap items-center gap-4">
          <Logo />
          <span className="font-mono text-[11px] uppercase tracking-[0.12em] text-inkmuted">
            Verify before you act.
          </span>
        </div>

        <nav className="flex flex-wrap items-center gap-6 font-mono text-[11px] uppercase tracking-[0.12em] text-inksoft" aria-label="Footer">
          <Link href="/analyze" className="transition-colors hover:text-accent">
            Analyze
          </Link>
          <Link href="/history" className="transition-colors hover:text-accent">
            History
          </Link>
          <Link href="/#dissect" className="transition-colors hover:text-accent">
            Anatomy
          </Link>
          <Link href="/privacy" className="transition-colors hover:text-accent">
            Privacy
          </Link>
          <Link href="/terms" className="transition-colors hover:text-accent">
            Terms
          </Link>
        </nav>
      </div>
    </footer>
  );
}
