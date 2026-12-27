import type { Metadata } from "next";
import "./globals.css";
import "./analysis.css";
import { Instrument_Serif, JetBrains_Mono, Plus_Jakarta_Sans } from "next/font/google";
import { Analytics } from "@vercel/analytics/react";
import { MotionProvider } from "../components/MotionPrimitives";

const bodyFont = Plus_Jakarta_Sans({
  subsets: ["latin"],
  variable: "--font-body",
  weight: ["400", "500", "600", "700", "800"],
  display: "swap",
});

const serifFont = Instrument_Serif({
  subsets: ["latin"],
  variable: "--font-serif",
  weight: ["400"],
  style: ["normal", "italic"],
  display: "swap",
});

const monoFont = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

export const metadata: Metadata = {
  metadataBase: new URL("https://frostbyte-xfvz.vercel.app"),
  title: {
    default: "CyberShield",
    template: "%s | CyberShield",
  },
  description: "Paste a suspicious message or link. Spot the scam before it lands.",
  openGraph: {
    title: "CyberShield",
    description: "Paste a suspicious message or link. Spot the scam before it lands.",
    url: "https://frostbyte-xfvz.vercel.app",
    siteName: "CyberShield",
    locale: "en_US",
    type: "website",
    images: [{ url: "/og.svg", width: 1200, height: 630 }],
  },
  twitter: {
    card: "summary_large_image",
    title: "CyberShield",
    description: "Paste a suspicious message or link. Spot the scam before it lands.",
    images: ["/og.svg"],
  },
  robots: { index: true, follow: true },
  icons: { icon: "/favicon.svg", apple: "/icon.svg" },
  manifest: "/manifest.json",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${bodyFont.variable} ${serifFont.variable} ${monoFont.variable}`}
    >
      <body className="min-h-screen bg-ink font-body text-paper antialiased">
        <a href="#main-content" className="skip-to-content">
          Skip to content
        </a>
        <div className="film-grain" aria-hidden="true" />
        <MotionProvider>
          <main id="main-content" className="relative z-10">
            {children}
          </main>
        </MotionProvider>
        <Analytics />
      </body>
    </html>
  );
}
