import React from "react";

export default function ExecutiveSummary({ summary, status, progress, stats }) {
  return (
    <div className="relative scanline rounded-lg border border-edge bg-panel/80 p-5 overflow-hidden">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-neon text-sm tracking-[0.3em] uppercase">
          Campaign Briefing
        </h2>
        <span className="text-xs text-muted">
          <span className="text-cyan">{status}</span>
          {progress > 0 && progress < 100 ? ` · ${progress}%` : ""}
        </span>
      </div>

      <p className="text-sm leading-relaxed text-slate-200 min-h-[3rem]">
        {summary || "Awaiting prioritization. Upload recon data and launch the pipeline to generate the campaign briefing."}
      </p>

      {stats && (
        <div className="mt-4 grid grid-cols-3 gap-3 text-center">
          <Stat label="Hosts" value={stats.hosts} accent="text-cyan" />
          <Stat label="Exposed Secrets" value={stats.exposed} accent="text-warn" />
          <Stat label="Top Score" value={stats.topScore} accent="text-neon" />
        </div>
      )}
    </div>
  );
}

function Stat({ label, value, accent }) {
  return (
    <div className="rounded border border-edge bg-ink/60 py-2">
      <div className={`text-lg font-bold ${accent}`}>{value}</div>
      <div className="text-[10px] uppercase tracking-widest text-muted">{label}</div>
    </div>
  );
}
