import type { Config } from "tailwindcss";

const colors = {
  // Kinetic Brutalist Cinema palette — zero AI purple/cyan/lime slop
  paper: "#F4F1EA",
  parchment: "#E9E4DA",
  surface: "#FFFFFF",
  stone: "#DBD5C9",
  ink: "#0B0B0A",
  inksurface: "#131311",
  inkraised: "#1A1A17",
  inksoft: "#9B9A93",
  inkmuted: "#6B6B65",
  line: "rgba(11, 11, 10, 0.12)",
  linestrong: "rgba(11, 11, 10, 0.24)",
  darkline: "rgba(244, 241, 234, 0.12)",
  darklinestrong: "rgba(244, 241, 234, 0.24)",
  // Signature accent: Racing / Signal Vermilion
  accent: "#FF3B1F",
  accentdark: "#E02E14",
  accentsoft: "rgba(255, 59, 31, 0.12)",
  // Semantic ink-grade risk hues
  danger: "#FF453A",
  dangersoft: "rgba(255, 69, 58, 0.14)",
  warn: "#F5A524",
  warnsoft: "rgba(245, 165, 36, 0.14)",
  ok: "#2DD47E",
  oksoft: "rgba(45, 212, 126, 0.13)",
  // Legacy aliases kept mapped harmoniously
  obsidian: "#0B0B0A",
  midnight: "#131311",
  carbon: "#131311",
  acidLime: "#FF3B1F",
  electricCyan: "#F4F1EA",
  emerald: "#2DD47E",
  ember: "#F5A524",
  neon: "#FF3B1F",
};

const config: Config = {
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors,
      fontFamily: {
        display: ["var(--font-body)", "ui-sans-serif", "system-ui", "sans-serif"],
        body: ["var(--font-body)", "ui-sans-serif", "system-ui", "sans-serif"],
        serif: ["var(--font-serif)", "Georgia", "Cambria", "serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        paper: "0 2px 10px rgba(11, 11, 10, 0.06), 0 24px 60px -24px rgba(11, 11, 10, 0.25)",
        instrument: "0 30px 90px -25px rgba(0, 0, 0, 0.78), 0 0 0 1px rgba(244, 241, 234, 0.11)",
        signal: "0 14px 40px -12px rgba(255, 59, 31, 0.55)",
      },
    },
  },
  plugins: [],
};

export default config;
