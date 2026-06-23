export default function ResultsLoading() {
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

      <section className="mt-10 intelligence-grid">
        <div className="space-y-6">
          <div className="intelligence-panel">
            <div className="h-3 w-36 animate-pulse rounded bg-slate-800" />
            <div className="mt-6 space-y-4">
              <div className="h-8 w-3/4 animate-pulse rounded bg-slate-800" />
              <div className="h-4 w-full animate-pulse rounded bg-slate-800" />
              <div className="h-4 w-5/6 animate-pulse rounded bg-slate-800" />
            </div>
            <div className="mt-6 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
              {[...Array(4)].map((_, i) => (
                <div key={i} className="metric-card">
                  <div className="h-3 w-20 animate-pulse rounded bg-slate-800" />
                  <div className="mt-4 h-7 w-16 animate-pulse rounded bg-slate-800" />
                </div>
              ))}
            </div>
          </div>

          <div className="grid gap-6 xl:grid-cols-[1.02fr_0.98fr]">
            <div className="intelligence-panel space-y-4">
              <div className="h-3 w-40 animate-pulse rounded bg-slate-800" />
              <div className="h-4 w-full animate-pulse rounded bg-slate-800" />
              <div className="h-24 w-full animate-pulse rounded-2xl bg-slate-800" />
            </div>
            <div className="space-y-6">
              <div className="intelligence-panel space-y-4">
                <div className="h-3 w-28 animate-pulse rounded bg-slate-800" />
                {[...Array(3)].map((_, i) => (
                  <div key={i} className="h-12 w-full animate-pulse rounded-xl bg-slate-800" />
                ))}
              </div>
              <div className="intelligence-panel">
                <div className="h-3 w-32 animate-pulse rounded bg-slate-800" />
                <div className="mt-4 flex flex-wrap gap-2">
                  {[...Array(4)].map((_, i) => (
                    <div key={i} className="h-6 w-20 animate-pulse rounded-full bg-slate-800" />
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-6">
          <div className="intelligence-panel space-y-4">
            <div className="h-3 w-28 animate-pulse rounded bg-slate-800" />
            {[...Array(4)].map((_, i) => (
              <div key={i} className="h-16 w-full animate-pulse rounded-xl bg-slate-800" />
            ))}
          </div>
          <div className="intelligence-panel space-y-4">
            <div className="h-3 w-48 animate-pulse rounded bg-slate-800" />
            {[...Array(4)].map((_, i) => (
              <div key={i} className="h-12 w-full animate-pulse rounded-xl bg-slate-800" />
            ))}
            <div className="h-16 w-full animate-pulse rounded-2xl bg-slate-800" />
          </div>
          <div className="intelligence-panel space-y-4">
            <div className="h-3 w-36 animate-pulse rounded bg-slate-800" />
            {[...Array(2)].map((_, i) => (
              <div key={i} className="h-12 w-full animate-pulse rounded-xl bg-slate-800" />
            ))}
            <div className="h-20 w-full animate-pulse rounded-2xl bg-slate-800" />
            <div className="h-24 w-full animate-pulse rounded-2xl bg-slate-800" />
          </div>
        </div>
      </section>
    </div>
  );
}
