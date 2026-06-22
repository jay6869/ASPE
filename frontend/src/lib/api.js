// Thin fetch wrapper around the ASPE API. The X-API-Key is read from the
// in-app key field and persisted in component state (never localStorage).

const BASE = "/api/v1";

export function makeClient(apiKey) {
  const headers = { "X-API-Key": apiKey };

  async function json(path, opts = {}) {
    const res = await fetch(`${BASE}${path}`, {
      ...opts,
      headers: { ...headers, ...(opts.headers || {}) },
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json();
  }

  return {
    health: () => json("/health"),
    createScan: (formData, name) =>
      fetch(`${BASE}/scans?name=${encodeURIComponent(name)}`, {
        method: "POST",
        headers,
        body: formData,
      }).then((r) => {
        if (!r.ok) throw new Error(`${r.status}`);
        return r.json();
      }),
    prioritize: (batchId) =>
      json(`/prioritize?batch_id=${batchId}`, { method: "POST" }),
    getScan: (batchId) => json(`/scans/${batchId}`),
    getClusters: (batchId) => json(`/clusters/${batchId}`),
    statusSocket: (batchId) =>
      new WebSocket(
        `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}` +
          `${BASE}/scans/${batchId}/status?api_key=${encodeURIComponent(apiKey)}`
      ),
  };
}
