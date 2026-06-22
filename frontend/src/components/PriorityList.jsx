import React, { useState } from "react";

function scoreColor(s) {
  if (s >= 75) return "text-warn";
  if (s >= 50) return "text-amber";
  return "text-cyan";
}

function Bar({ label, value }) {
  return (
    <div className="flex items-center gap-2 text-[11px]">
      <span className="w-20 text-muted uppercase tracking-wider">{label}</span>
      <div className="flex-1 h-1.5 rounded bg-ink overflow-hidden">
        <div
          className="h-full bg-gradient-to-r from-cyan to-neon"
          style={{ width: `${Math.min(100, value)}%` }}
        />
      </div>
      <span className="w-8 text-right text-slate-300">{Math.round(value)}</span>
    </div>
  );
}

function HostRow({ host, rank, expanded, onToggle }) {
  return (
    <div className="border border-edge rounded-md bg-panel/60 hover:border-neon/40 transition-colors">
      <button
        onClick={onToggle}
        className="w-full flex items-center gap-3 px-3 py-2.5 text-left"
      >
        <span className="text-muted text-xs w-8">#{rank}</span>
        <span className="flex-1 truncate text-slate-100 text-sm">
          {host.hostname}
        </span>
        {host.sensitive_paths?.length > 0 && (
          <span className="text-warn text-[10px] border border-warn/40 rounded px-1.5 py-0.5">
            {host.sensitive_paths.length} EXPOSED
          </span>
        )}
        <span className={`font-bold text-sm ${scoreColor(host.priority_score)}`}>
          {host.priority_score}
        </span>
        <span className="text-muted text-xs">{expanded ? "▲" : "▼"}</span>
      </button>

      {expanded && (
        <div className="px-4 pb-4 pt-1 space-y-3 border-t border-edge">
          {host.attack_chain && (
            <div className="text-xs text-neon">
              <span className="text-muted">chain:</span> {host.attack_chain}
            </div>
          )}
          <p className="text-sm text-slate-300 leading-relaxed">
            {host.rank_reason || "No AI reasoning available."}
          </p>

          <div className="space-y-1.5">
            <Bar label="Anomaly" value={host.scores.anomaly} />
            <Bar label="Exposure" value={host.scores.exposure} />
            <Bar label="Business" value={host.scores.business_value} />
            <Bar label="CVE" value={host.scores.cve} />
          </div>

          {host.technologies?.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {host.technologies.map((t) => (
                <span key={t} className="text-[10px] text-cyan border border-cyan/30 rounded px-1.5 py-0.5">
                  {t}
                </span>
              ))}
            </div>
          )}

          {host.next_step && (
            <div>
              <div className="text-[10px] text-muted uppercase tracking-widest mb-1">
                Next step
              </div>
              <code className="block bg-ink rounded border border-edge px-3 py-2 text-xs text-neon overflow-x-auto">
                $ {host.next_step}
              </code>
            </div>
          )}

          {host.cves?.length > 0 && (
            <div className="text-xs text-amber">
              CVEs: {host.cves.map((c) => c.id).join(", ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function PriorityList({ hosts }) {
  const [open, setOpen] = useState(null);

  return (
    <div className="rounded-lg border border-edge bg-panel/40 p-4">
      <h2 className="text-neon text-sm tracking-[0.3em] uppercase mb-3">
        Priority Targets ({hosts.length})
      </h2>
      {hosts.length === 0 ? (
        <p className="text-muted text-sm py-8 text-center">
          No targets yet. Run the pipeline to populate the kill list.
        </p>
      ) : (
        <div className="space-y-2 max-h-[70vh] overflow-y-auto pr-1">
          {hosts.map((h, i) => (
            <HostRow
              key={h.host_id}
              host={h}
              rank={i + 1}
              expanded={open === h.host_id}
              onToggle={() => setOpen(open === h.host_id ? null : h.host_id)}
            />
          ))}
        </div>
      )}
    </div>
  );
}
