import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Threat Casefile",
  description:
    "View the analysis results, threat casefile, manipulation map, and intervention guidance for your submitted scan.",
  robots: {
    index: false,
    follow: false,
  },
};

export default function ResultsLayout({ children }: { children: React.ReactNode }) {
  return children;
}
