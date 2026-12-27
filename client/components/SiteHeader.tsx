"use client";

import Link from "next/link";
import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ArrowUpRight, Menu, X } from "lucide-react";
import { Logo } from "./Logo";
import { CINEMA_EASE } from "./MotionPrimitives";

export type HeaderRoute = "home" | "analyze" | "results" | "history";

const LINKS: { key: HeaderRoute; label: string; href: string }[] = [
  { key: "home", label: "Home", href: "/" },
  { key: "analyze", label: "Analyze", href: "/analyze" },
  { key: "history", label: "History", href: "/history" },
];

export function SiteHeader({ active = "home" }: { active?: HeaderRoute }) {
  const [open, setOpen] = useState(false);

  return (
    <header className="sticky top-0 z-40 border-b border-darkline bg-ink/80 backdrop-blur-md">
      <div className="mx-auto flex h-[66px] max-w-[80rem] items-center justify-between px-5 sm:px-8">
        <Link href="/" className="shrink-0" aria-label="CyberShield home">
          <Logo />
        </Link>

        <nav className="hidden items-center gap-1 md:flex" aria-label="Primary">
          {LINKS.map((item) => {
            const isActive =
              active === item.key || (active === "results" && item.key === "history");
            return (
              <Link
                key={item.key}
                href={item.href}
                aria-current={active === item.key ? "page" : undefined}
                className={`relative px-4 py-2 font-mono text-[12px] font-semibold uppercase tracking-[0.12em] transition-colors ${
                  isActive ? "text-paper" : "text-inksoft hover:text-paper"
                }`}
              >
                {item.label}
                {isActive && (
                  <motion.span
                    layoutId="header-active-bar"
                    className="absolute inset-x-4 bottom-0.5 h-[2px] bg-accent"
                    transition={{ type: "spring", stiffness: 420, damping: 34 }}
                  />
                )}
              </Link>
            );
          })}
        </nav>

        <div className="flex items-center gap-2.5">
          <Link
            href="/analyze"
            className="btn-shutter hidden items-center gap-1.5 rounded-full bg-accent px-5 py-2.5 text-[13px] font-bold text-white transition-colors hover:bg-accentdark sm:inline-flex"
          >
            Scan now
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>

          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            className="inline-flex h-10 w-10 items-center justify-center rounded-full border border-darkline text-paper md:hidden"
          >
            {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      <AnimatePresence>
        {open && (
          <motion.nav
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.25, ease: CINEMA_EASE }}
            className="overflow-hidden border-t border-darkline bg-inksurface md:hidden"
            aria-label="Mobile navigation"
          >
            <div className="flex flex-col gap-1 px-5 py-4">
              {LINKS.map((item) => (
                <Link
                  key={item.key}
                  href={item.href}
                  onClick={() => setOpen(false)}
                  className={`rounded-lg px-3.5 py-2.5 font-mono text-[13px] font-semibold uppercase tracking-[0.12em] ${
                    active === item.key ? "bg-inkraised text-accent" : "text-inksoft hover:text-paper"
                  }`}
                >
                  {item.label}
                </Link>
              ))}
            </div>
          </motion.nav>
        )}
      </AnimatePresence>
    </header>
  );
}
