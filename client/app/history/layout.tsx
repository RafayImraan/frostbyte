import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Command Center",
  description:
    "Campaign intelligence, cluster tracking, and scan history for CyberShield threat detection platform.",
  openGraph: {
    title: "Command Center | CyberShield",
    description:
      "Campaign intelligence, cluster tracking, and scan history for CyberShield threat detection platform.",
  },
};

export default function HistoryLayout({ children }: { children: React.ReactNode }) {
  return children;
}
