import React from "react";
import { Monitor } from "lucide-react";
const label = (s) =>
  s.replaceAll("-", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const clock = (e) => e.timestamp.slice(11, 19);
export function chainData(rows) {
  const groups = new Map();
  for (const event of rows) {
    for (const match of event.matches) {
      const host = event.host.toLowerCase() || "?" + event.id;
      if (!groups.has(host))
        groups.set(host, {
          host: event.host || "Unknown host",
          nodes: new Map(),
        });
      const lane = groups.get(host);
      const tactic = match.tactics[0];

      if (!lane.nodes.has(match.tech))
        lane.nodes.set(match.tech, { match, tactic, events: [] });
      const node = lane.nodes.get(match.tech);
      if (node.events.at(-1) !== event) node.events.push(event);
    }
  }
  const lanes = [...groups.values()].map((lane) => {
    const nodes = [...lane.nodes.values()],
      counts = {},
      edges = [],
      byGuid = new Map();
    const columns = [];
    for (const n of nodes) {
      if (columns.at(-1) !== n.tactic) columns.push(n.tactic);
      const col = columns.length - 1;
      n.x = col * 210 + 12;
      n.y = 78 + (counts[col] || 0) * 94;
      counts[col] = (counts[col] || 0) + 1;
      for (const e of n.events)
        if (e.guid && [1, 4688].includes(e.event))
          byGuid.set(e.guid.toLowerCase(), [n, e]);
    }
    for (const [i, n] of nodes.entries()) {
      const sources = new Set();
      for (const e of n.events) {
        const ref = byGuid.get((e.pguid || e.guid).toLowerCase());
        if (!ref || ref[0] === n || ref[1].id >= e.id || sources.has(ref[0]))
          continue;
        if (e.pguid ? e.parentId !== ref[1].id : e.node !== ref[1].id) continue;
        sources.add(ref[0]);
        edges.push({
          from: ref[0],
          to: n,
          solid: true,
          reason:
            (e.pguid ? "Parent–child" : "Same process") +
            " · GUID #" +
            (ref[1].id + 1) +
            " → #" +
            (e.id + 1),
        });
      }
      const prev = nodes[i - 1];
      if (
        prev &&
        !sources.has(prev) &&
        prev.events[0].timestamp < n.events[0].timestamp
      )
        edges.push({
          from: prev,
          to: n,
          reason:
            "Inferred from first observation · " +
            clock(prev.events[0]) +
            " → " +
            clock(n.events[0]),
        });
    }
    return {
      ...lane,
      nodes,
      edges,
      columns,
      height: 90 + Math.max(...Object.values(counts)) * 94 + edges.length * 7,
    };
  });
  return { lanes };
}
function route({ from: a, to: b }, floor) {
  const dir = b.x >= a.x ? 1 : -1;
  const x = a.x + (dir === 1 ? 172 : 0),
    y = a.y + 37,
    end = b.x + (dir === 1 ? 0 : 172),
    v = b.y + 37;
  if (a.x === b.x)
    return (
      "M" +
      (a.x + 86) +
      " " +
      (a.y + (v > y ? 74 : 0)) +
      " V" +
      (b.y + (v > y ? 0 : 74))
    );
  if (Math.abs(a.x - b.x) === 210)
    return "M" + x + " " + y + " h" + 19 * dir + " V" + v + " H" + end;
  return (
    "M" +
    x +
    " " +
    y +
    " h" +
    14 * dir +
    " V" +
    floor +
    " H" +
    (end - 14 * dir) +
    " V" +
    v +
    " H" +
    end
  );
}
export function Chain({ data, focus, pick }) {
  const { lanes } = data;
  if (!lanes.length)
    return (
      <p>No techniques matched. Open Timeline to inspect the events.</p>
    );
  return (
    <>
      <div className="legend">
        <i />
        GUID link <i className="dash" />
        Inferred sequence <em />
        Suspicious
      </div>
      <div className="board">
        <div
          style={{
            width: Math.max(...lanes.map((l) => l.columns.length)) * 210,
          }}
        >
          {lanes.map(({ host, columns, nodes, edges, height }, i) => (
            <div key={i} className="lane" style={{ height }}>
              <div className="columns">
                {columns.map((c, j) => (
                  <strong key={j}>{label(c)}</strong>
                ))}
              </div>
              <div className="host">
                <Monitor />
                {host}
              </div>
              <svg width="100%" height={height}>
                <defs>
                  {["solid", "guess"].map((s) => (
                    <marker
                      key={s}
                      id={s + i}
                      markerWidth="6"
                      markerHeight="6"
                      refX="6"
                      refY="3"
                      orient="auto"
                    >
                      <path
                        d="M0 0 L6 3 L0 6Z"
                        fill={s === "solid" ? "#62d6bb" : "#919bad"}
                      />
                    </marker>
                  ))}
                </defs>
                {edges.map((edge, j) => (
                  <path
                    key={j}
                    d={route(edge, height - 10 - j * 7)}
                    stroke={edge.solid ? "#62d6bb" : "#919bad"}
                    strokeWidth="1.6"
                    strokeDasharray={edge.solid ? "" : "5 4"}
                    markerEnd={
                      "url(#" + (edge.solid ? "solid" : "guess") + i + ")"
                    }
                    fill="none"
                  >
                    <title>{edge.reason}</title>
                  </path>
                ))}
              </svg>
              {nodes.map((n) => (
                <button
                  key={n.match.tech}
                  title={n.match.name}
                  style={{ left: n.x, top: n.y }}
                  onClick={() => pick(n)}
                  className={"tech " + (focus === n ? "chosen" : "")}
                >
                  <span>
                    {n.match.suspicious && <em />}
                    {n.match.tech} · {n.events.length} event
                  </span>
                  <strong>{n.match.name}</strong>
                  <small>{clock(n.events[0])} UTC</small>
                </button>
              ))}
            </div>
          ))}
        </div>
      </div>
      <div className="story">
        <h2>Behavior summary</h2>
        {lanes.map((l, i) => (
          <p key={i}>
            <b>{l.host}</b> ·{" "}
            {l.nodes
              .map(
                (n) =>
                  clock(n.events[0]) +
                  " — " +
                  n.match.reason.replace(/\.$/, "") +
                  " (" +
                  n.events.length +
                  " event).",
              )
              .join(" ")}
          </p>
        ))}
        <small>
          First observed in UTC. Timing alone does not establish
          causation or movement between hosts.
        </small>
      </div>
    </>
  );
}
