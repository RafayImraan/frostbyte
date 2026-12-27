import { SiteHeader } from "../../components/SiteHeader";

export default function HistoryLoading() {
  return (
    <div className="min-h-screen bg-ink text-paper">
      <SiteHeader active="history" />
      <div className="mx-auto max-w-[80rem] px-5 pb-20 pt-14 sm:px-8">
        <div className="border-b border-darkline pb-10">
          <div className="h-3 w-28 animate-pulse rounded bg-inkraised" />
          <div className="mt-4 h-14 w-1/2 animate-pulse rounded-xl bg-inkraised" />
          <div className="mt-10 grid gap-4 sm:grid-cols-3">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-28 animate-pulse rounded-2xl border border-darkline bg-inksurface" />
            ))}
          </div>
        </div>
        <div className="mt-10 grid gap-8 lg:grid-cols-[0.82fr_1.18fr]">
          <div className="h-72 animate-pulse rounded-[1.35rem] border border-darkline bg-inksurface" />
          <div className="space-y-4">
            {[0, 1].map((i) => (
              <div key={i} className="h-44 animate-pulse rounded-[1.35rem] border border-darkline bg-inksurface" />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
