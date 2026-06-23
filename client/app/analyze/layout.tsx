import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Analyze Threat Artifact",
  description:
    "Submit suspicious messages, phishing content, or wallet lures for AI-powered threat analysis and attacker intent reconstruction.",
  openGraph: {
    title: "Analyze Threat Artifact | CyberShield",
    description:
      "Submit suspicious messages, phishing content, or wallet lures for AI-powered threat analysis and attacker intent reconstruction.",
  },
};

export default function AnalyzeLayout({ children }: { children: React.ReactNode }) {
  return children;
}
