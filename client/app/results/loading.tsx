import { ConsoleHeader, RadarVisual } from "../../components/analysis/AnalysisUI";

export default function ResultsLoading() {
  return (
    <div className="analysis-page">
      <ConsoleHeader active="results" />
      <div className="analysis-shell">
        <div className="analysis-result-hero">
          <div>
            <div className="h-3 w-28 animate-pulse rounded bg-inkraised" />
            <div className="mt-5 h-14 w-3/4 animate-pulse rounded-xl bg-inkraised" />
          </div>
          <div className="dossier-card analysis-risk-card">
            <div className="analysis-loading-panel">
              <RadarVisual label="Loading threat casefile" />
              <div>
                <p className="analysis-loading-kicker">Loading</p>
                <h2 className="analysis-loading-title">Preparing casefile</h2>
              </div>
            </div>
          </div>
        </div>
        <div className="analysis-metrics-grid">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-2xl border border-darkline bg-inksurface" />
          ))}
        </div>
      </div>
    </div>
  );
}
