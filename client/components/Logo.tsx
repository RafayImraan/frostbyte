export function Logo({ dark = true }: { dark?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none">
      <svg
        width="28"
        height="28"
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        <rect
          width="32"
          height="32"
          rx="7"
          fill={dark ? "#FF3B1F" : "#0B0B0A"}
        />
        <path
          d="M16 6.5L23.5 9.8V15.4C23.5 20.1 20.3 23.7 16 25.5C11.7 23.7 8.5 20.1 8.5 15.4V9.8L16 6.5Z"
          stroke={dark ? "#0B0B0A" : "#F4F1EA"}
          strokeWidth="2.1"
          strokeLinejoin="round"
        />
        <circle cx="16" cy="15.5" r="2.7" fill={dark ? "#0B0B0A" : "#FF3B1F"} />
      </svg>
      <span
        className={`text-[16px] font-extrabold tracking-[-0.035em] ${
          dark ? "text-paper" : "text-ink"
        }`}
      >
        CyberShield
      </span>
    </span>
  );
}
