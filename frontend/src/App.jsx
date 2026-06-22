import React, { useEffect, useRef, useState } from "react";
import { makeClient } from "./lib/api.js";
import ExecutiveSummary from "./components/ExecutiveSummary.jsx";
import PriorityList from "./components/PriorityList.jsx";
import ClusterScatter from "./components/ClusterScatter.jsx";

export default function App() {
  const [apiKey, setApiKey] = useState("demo-secret-key-change-me");
  const [files, setFiles] = useState([]);
  const [batchId, setBatchId] = useState(null);
  const [scan, setScan] = useState(null);
  const [clusters, setClusters] = useState(null);
  const [status, setStatus] = useState("idle");
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState("");
  const wsRef = useRef(null);

  const client = makeClient(apiKey);

  async function launch() {
    setError("");
    if (!files.length) {
      setError("Select at least one Nmap XML or httpx JSON file.");
      return;
    }
    try {
      const fd = new FormData();
      files.forEach((f) => fd.append("files", f));
      const { batch_id } = await client.createScan(fd, "campaign");
      setBatchId(batch_id);
      setStatus("ingesting");
      // brief wait for ingestion, then kick off the pipeline
      setTimeout(async () => {
        await client.prioritize(batch_id);
        openSocket(batch_id);
      }, 1500);
    } catch (e) {
      setError(`Launch failed: ${e.message}`);
    }
  }

  function openSocket(id) {
    if (wsRef.current) wsRef.current.close();
    const ws = client.statusSocket(id);
    wsRef.current = ws;
    ws.onmessage = (ev) => {
      const data = JSON.parse(ev.data);
      setStatus(data.status);
      setProgress(data.progress || 0);
      if (data.status === "done" || data.status === "failed") {
        ws.close();
        refresh(id);
      }
    };
    ws.onerror = () => setError("WebSocket error — check API key.");
  }

  async function refresh(id) {
    try {
      const s = await client.getScan(id);
      setScan(s);
      const c = await client.getClusters(id);
      setClusters(c);
    } catch (e) {
      setError(`Fetch failed: ${e.message}`);
    }
  }

  useEffect(() => () => wsRef.current?.close(), []);

  const hosts = scan?.top_hosts || [];
  const stats = scan
    ? {
        hosts: hosts.length,
        exposed: hosts.filter((h) => h.sensitive_paths?.length).length,
        topScore: hosts[0]?.priority_score ?? "—",
      }
    : null;

  return (
    <div className="min-h-screen px-4 py-6 md:px-8 max-w-[1400px] mx-auto">
      <header className="flex flex-col md:flex-row md:items-end justify-between gap-4 mb-6">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">
            <span className="text-neon">ASPE</span>
            <span className="text-muted text-sm ml-3 tracking-widest">
              ATTACK SURFACE PRIORITIZATION ENGINE
            </span>
          </h1>
          <p className="text-xs text-muted mt-1">
            10,000 hosts in. The 50 that matter out.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder="X-API-Key"
            className="bg-ink border border-edge rounded px-3 py-1.5 text-xs w-44 focus:border-neon outline-none"
          />
        </div>
      </header>

      <div className="rounded-lg border border-edge bg-panel/60 p-4 mb-6 flex flex-col md:flex-row gap-3 md:items-center">
        <input
          type="file"
          multiple
          accept=".xml,.json,.txt"
          onChange={(e) => setFiles(Array.from(e.target.files))}
          className="text-xs text-slate-300 file:mr-3 file:rounded file:border-0 file:bg-edge file:px-3 file:py-1.5 file:text-neon"
        />
        <button
          onClick={launch}
          className="bg-neon/90 hover:bg-neon text-ink font-bold text-sm rounded px-5 py-2 transition-colors"
        >
          ▶ Launch Pipeline
        </button>
        {batchId && (
          <span className="text-xs text-muted">
            batch #{batchId} · <span className="text-cyan">{status}</span>
          </span>
        )}
        {error && <span className="text-xs text-warn">{error}</span>}
      </div>

      <div className="mb-6">
        <ExecutiveSummary
          summary={scan?.summary}
          status={status}
          progress={progress}
          stats={stats}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <PriorityList hosts={hosts} />
        <ClusterScatter data={clusters} />
      </div>

      <footer className="text-center text-[11px] text-muted mt-8">
        ASPE MVP · DeepSeek-orchestrated · for authorized engagements only
      </footer>
    </div>
  );
}
