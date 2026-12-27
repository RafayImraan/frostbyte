export function RiskMeter({ score }: { score: number }) {
  const clamped = Math.min(100, Math.max(0, score));
  const gradient = clamped < 40 ? "from-emerald-400" : clamped < 70 ? "from-amber-400" : "from-rose-500";
  return (
    <div className="bg-midnight border border-line rounded-2xl p-4" role="meter" aria-label="Risk score" aria-valuenow={clamped} aria-valuemin={0} aria-valuemax={100}>
      <div className="flex items-center justify-between text-xs text-inksoft">
        <span>Risk Score</span>
        <span>{clamped}/100</span>
      </div>
      <div className="mt-3 h-2 rounded-full bg-parchment">
        <div className={`h-2 rounded-full bg-gradient-to-r ${gradient} to-neon`} style={{ width: `${clamped}%` }} aria-label={`Risk score: ${clamped} out of 100`} />
      </div>
    </div>
  );
}
