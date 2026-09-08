import type { Metadata } from "next";
import "./globals.css";
import { Space_Grotesk, Inter } from "next/font/google";
import { ThemeToggle } from "../components/ThemeToggle";
import { Analytics } from "@vercel/analytics/react";
 
const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  variable: "--font-display",
});

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-body",
});

export const metadata: Metadata = {
  metadataBase: new URL("https://frostbyte-xfvz.vercel.app"),
  title: {
    default: "CyberShield",
    template: "%s | CyberShield",
  },
  description:
    "Real-time scam detection and intervention platform for phishing, fraud, and malicious trust workflows.",
  openGraph: {
    title: "CyberShield",
    description:
      "Real-time scam detection and intervention platform for phishing, fraud, and malicious trust workflows.",
    url: "https://frostbyte-xfvz.vercel.app",
    siteName: "CyberShield",
    locale: "en_US",
    type: "website",
    images: [{ url: "/og.svg", width: 1200, height: 630 }],
  },
  twitter: {
    card: "summary_large_image",
    title: "CyberShield",
    description:
      "Real-time scam detection and intervention platform for phishing, fraud, and malicious trust workflows.",
    images: ["/og.svg"],
  },
  robots: {
    index: true,
    follow: true,
  },
  icons: {
    icon: "/favicon.svg",
    apple: "/icon.svg",
  },
  manifest: "/manifest.json",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className={`${spaceGrotesk.variable} ${inter.variable} bg-cyber`}>
        <a href="#main-content" className="skip-to-content">
          Skip to content
        </a>
        <div className="min-h-screen relative overflow-hidden">
          <div className="absolute inset-0 grid-overlay" />
          <div className="relative z-10">
            <main id="main-content">{children}</main>
          </div>
          <ThemeToggle />
        </div>
        <Analytics />
      </body>
    </html>
  );
}
