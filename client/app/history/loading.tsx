export default function HistoryLoading() {
  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="flex items-center gap-3">
          <div className="h-11 w-11 animate-pulse rounded-xl bg-slate-800" />
          <div>
            <div className="h-5 w-32 animate-pulse rounded bg-slate-800" />
            <div className="mt-1 h-3 w-28 animate-pulse rounded bg-slate-800" />
          </div>
        </div>
        <div className="flex gap-3">
          <div className="h-10 w-24 animate-pulse rounded-full bg-slate-800" />
          <div className="h-10 w-32 animate-pulse rounded-full bg-slate-800" />
        </div>
      </header>

      <section className="mt-10 intelligence-panel">
        <div className="h-3 w-48 animate-pulse rounded bg-slate-800" />
        <div className="mt-6 space-y-4">
          <div className="h-8 w-2/3 animate-pulse rounded bg-slate-800" />
          <div className="h-4 w-full animate-pulse rounded bg-slate-800" />
          <div className="h-4 w-4/5 animate-pulse rounded bg-slate-800" />
        </div>
        <div className="mt-6 grid gap-4 md:grid-cols-3">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="metric-card">
              <div className="h-3 w-28 animate-pulse rounded bg-slate-800" />
              <div className="mt-4 h-8 w-16 animate-pulse rounded bg-slate-800" />
            </div>
          ))}
        </div>
      </section>

      <section className="mt-8 intelligence-grid">
        <div className="intelligence-panel">
          <div className="h-3 w-24 animate-pulse rounded bg-slate-800" />
          <div className="mt-5 space-y-4">
            {[...Array(3)].map((_, i) => (
              <div key={i} className="signal-list-item">
                <div className="flex items-center justify-between">
                  <div className="h-6 w-40 animate-pulse rounded bg-slate-800" />
                  <div className="h-6 w-16 animate-pulse rounded bg-slate-800" />
                </div>
                <div className="mt-4 flex gap-2">
                  {[...Array(3)].map((_, j) => (
                    <div key={j} className="h-5 w-16 animate-pulse rounded-full bg-slate-800" />
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-6">
          {[...Array(2)].map((_, i) => (
            <div key={i} className="intelligence-panel space-y-4">
              <div className="h-4 w-32 animate-pulse rounded bg-slate-800" />
              <div className="h-6 w-3/4 animate-pulse rounded bg-slate-800" />
              <div className="h-4 w-full animate-pulse rounded bg-slate-800" />
              <div className="h-4 w-5/6 animate-pulse rounded bg-slate-800" />
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
