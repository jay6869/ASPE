import React, { useEffect, useRef, useState } from "react";
import * as d3 from "d3";

const PALETTE = [
  "#39ff8b", "#3bd6ff", "#ffb454", "#ff5470", "#b48bff",
  "#ff8be0", "#8bffd6", "#ffe18b", "#8bb4ff", "#ff8b8b",
];

export default function ClusterScatter({ data }) {
  const ref = useRef(null);
  const [hover, setHover] = useState(null);

  useEffect(() => {
    if (!data || !data.points?.length) return;
    const points = data.points;
    const clusters = data.clusters || {};

    const width = ref.current.clientWidth;
    const height = 420;
    const svg = d3
      .select(ref.current)
      .attr("viewBox", `0 0 ${width} ${height}`)
      .attr("width", "100%")
      .attr("height", height);
    svg.selectAll("*").remove();

    const x = d3
      .scaleLinear()
      .domain(d3.extent(points, (d) => d.x))
      .range([30, width - 20])
      .nice();
    const y = d3
      .scaleLinear()
      .domain(d3.extent(points, (d) => d.y))
      .range([height - 30, 20])
      .nice();

    const color = (cid) =>
      cid === -1 ? "#3a4757" : PALETTE[((cid % PALETTE.length) + PALETTE.length) % PALETTE.length];

    // grid
    svg
      .append("g")
      .attr("stroke", "#16202c")
      .selectAll("line.v")
      .data(x.ticks(8))
      .join("line")
      .attr("x1", x).attr("x2", x).attr("y1", 20).attr("y2", height - 30);

    svg
      .append("g")
      .selectAll("circle")
      .data(points)
      .join("circle")
      .attr("cx", (d) => x(d.x))
      .attr("cy", (d) => y(d.y))
      .attr("r", (d) => 3 + (d.priority_score / 100) * 6)
      .attr("fill", (d) => color(d.cluster_id))
      .attr("fill-opacity", 0.75)
      .attr("stroke", (d) => color(d.cluster_id))
      .attr("stroke-opacity", 0.9)
      .style("cursor", "pointer")
      .on("mouseenter", (event, d) =>
        setHover({
          x: event.offsetX,
          y: event.offsetY,
          name: d.hostname,
          cluster: clusters[d.cluster_id]?.name || (d.cluster_id === -1 ? "Noise" : `Cluster ${d.cluster_id}`),
          score: d.priority_score,
        })
      )
      .on("mouseleave", () => setHover(null));
  }, [data]);

  const clusterList = Object.entries(data?.clusters || {});

  return (
    <div className="rounded-lg border border-edge bg-panel/40 p-4">
      <h2 className="text-neon text-sm tracking-[0.3em] uppercase mb-3">
        Semantic Cluster Map
      </h2>
      <div className="relative">
        <svg ref={ref} />
        {hover && (
          <div
            className="absolute pointer-events-none z-10 rounded border border-neon/50 bg-ink/95 px-2.5 py-1.5 text-xs"
            style={{ left: hover.x + 12, top: hover.y + 12 }}
          >
            <div className="text-slate-100">{hover.name}</div>
            <div className="text-cyan">{hover.cluster}</div>
            <div className="text-neon">score {hover.score}</div>
          </div>
        )}
      </div>

      {clusterList.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {clusterList.map(([cid, meta]) => (
            <span
              key={cid}
              className="text-[11px] border border-edge rounded px-2 py-1"
              style={{ color: PALETTE[((+cid % PALETTE.length) + PALETTE.length) % PALETTE.length] }}
              title={meta.description}
            >
              ● {meta.name}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
