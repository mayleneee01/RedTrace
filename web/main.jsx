import React, { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import cytoscape from "cytoscape";
import {
  Activity,
  Upload,
  Download,
  Network,
  ListTree,
  Search,
  Terminal,
  Globe,
  FileJson,
  ChevronDown,
  Monitor,

  Clock3,
  Layers,
  Maximize,
} from "lucide-react";
import "./style.css";
import { Chain, chainData } from "./chain";

const base = (s) => s.split(/[\\/]/).pop();
const title = (s) =>
  s.replaceAll("-", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const time = (e) => e.timestamp.slice(11, 23);
const unique = (a) => [...new Set(a.filter(Boolean))];
const tactics = (e) =>
  e.matches.length
    ? unique(e.matches.flatMap((m) => m.tactics))
    : ["Unmapped"];
function download(report, format) {
  const events = report.events.map(({ raw, ...rest }) => rest);
  const lines = events.map((e) =>
    [
      e.timestamp,
      e.host,
      e.source,
      e.event,
      e.process,
      e.matches
        .map((m) =>
          [m.tech, m.name, m.tactics, m.id, m.confidence, m.reason].join(" "),
        )
        .join(", ") || "Unmapped",
    ].join(" | "),
  );
  const content =
    format === "json"
      ? JSON.stringify(
          { filename: report.filename, version: report.version, events },
          null,
          2,
        )
      : [
          "# RedTrace",
          "",
          "Enterprise ATT&CK v" +
            report.version +
            " · " +
            events.length +
            " event",
          "",
          "UTC | Host | Source | ID | Process | Findings",
          "",
          ...lines.map((l) => "    " + l.replace(/[\r\n\u2028\u2029]/g, " ")),
        ].join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([content], { type: "application/octet-stream" }),
  );
  a.download = "RedTrace." + format;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function Tree({ rows, selected, select }) {
  const ref = useRef(),
    graph = useRef();
  const nodes = rows.filter((e) => e.node === e.id);
  useEffect(() => {
    if (!nodes.length || nodes.length > 600) return;
    const elements = [],
      ids = new Set(nodes.map((e) => e.id)),
      parents = new Set();
    for (const e of nodes) {
      const id = "n" + e.id;
      elements.push({
        data: {
          id,
          index: e.id,
          label:
            base(e.process).slice(0, 23) +
            "\n" +
            (e.pid || "—") +
            " · " +
            e.host.split(".")[0].slice(0, 14),
        },
      });
      let source;
      if (ids.has(e.parentId)) source = "n" + e.parentId;
      else if (e.parent) {
        source =
          "p" + JSON.stringify([e.host, e.pguid || e.ppid || e.id, e.parent]);
        if (!parents.has(source))
          elements.push({
            data: {
              id: source,
              label:
                base(e.parent).slice(0, 23) + "\nparent · " + (e.ppid || "—"),
            },
            classes: "ghost",
            selectable: false,
          });
        parents.add(source);
      }
      if (source) elements.push({ data: { source, target: id } });
    }
    const cy = (graph.current = cytoscape({
      container: ref.current,
      elements,
      layout: {
        name: "breadthfirst",
        directed: true,
        padding: 24,
        spacingFactor: 1.1,
      },
      style: [
        {
          selector: "node",
          style: {
            shape: "roundrectangle",
            width: 160,
            height: 54,
            label: "data(label)",
            "text-wrap": "wrap",
            "text-valign": "center",
            "font-family": "monospace",
            "font-size": 11,
            color: "#eee",
            "background-color": "#292c33",
            "border-width": 1,
            "border-color": "#50545f",
          },
        },
        {
          selector: ".ghost",
          style: { "border-style": "dashed", color: "#a3a6ae" },
        },
        {
          selector: "node:selected",
          style: { "border-color": "#78bfff", "background-color": "#21374f" },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "curve-style": "bezier",
            "target-arrow-shape": "triangle",
            "line-color": "#737986",
            "target-arrow-color": "#737986",
          },
        },
      ],
    }));
    cy.on("tap", "node", (evt) => {
      const i = evt.target.data("index");
      if (i != null) select(i);
    });
    return () => {
      cy.destroy();
      graph.current = null;
    };
  }, [rows]);
  useEffect(() => {
    graph.current?.nodes().unselect();
    graph.current?.getElementById("n" + selected.node).select();
  }, [selected, rows]);
  if (!nodes.length || nodes.length > 600)
    return (
      <p>
        {nodes.length
          ? "Narrow the results to 600 processes or fewer."
          : "No processes in these results."}
      </p>
    );
  return (
    <>
      <div className="tools">
        <select
          aria-label="Select process"
          value={selected.node ?? ""}
          onChange={(e) => select(Number(e.target.value))}
        >
          <option disabled value="">
            Select process
          </option>
          {nodes.map((e) => (
            <option key={e.id} value={e.id}>
              {time(e)} · {base(e.process).slice(0, 30)}
            </option>
          ))}
        </select>
        <button onClick={() => graph.current.fit(undefined, 20)}>
          <Maximize /> Fit to view
        </button>
      </div>
      <div className="graph" ref={ref} />
    </>
  );
}
function Detail({ e, focus, select, edges }) {
  const [raw, toggle] = useState(false);
  return (
    <aside>
      <div className="row">
        <h2>{focus ? "Technique evidence" : "Event details"}</h2>
        <code>#{String(e.id + 1).padStart(3, "0")}</code>
      </div>
      {focus && (
        <>
          <select
            className="proof"
            aria-label="Supporting events"
            value={e.id}
            onChange={(ev) => select(+ev.target.value)}
          >
            {focus.events.map((a) => (
              <option key={a.id} value={a.id}>
                #{a.id + 1} · {time(a)} · {a.source} {a.event}
              </option>
            ))}
          </select>
          {edges
            .filter((x) => x.to === focus || x.from === focus)
            .map((x, i) => (
              <p key={i}>
                {x.from.match.tech} → {x.to.match.tech}
                <br />
                {x.reason}
              </p>
            ))}
        </>
      )}
      <div className="tabs">
        {["Summary", "Raw log"].map((s, i) => (
          <button
            key={s}
            className={raw === !!i ? "active" : ""}
            onClick={() => toggle(!!i)}
          >
            {s}
          </button>
        ))}
      </div>
      {raw ? (
        <pre>{JSON.stringify(e.raw, null, 2)}</pre>
      ) : (
        <>
          <h3>MITRE ATT&CK</h3>
          {e.matches.map((m) => (
            <section key={m.id}>
              <b className={m.suspicious ? "red" : ""}>{m.tech}</b>　
              <strong>{m.name}</strong>
              <p>{m.tactics.map(title).join(" · ")}</p>
              <div className="row">
                <code>{m.id}</code>
                <span className="green">Confidence · {m.confidence}</span>
              </div>
              <p>{m.reason}</p>
              <strong>Detection guidance</strong>
              <p>{m.advice}</p>
              <p>{m.description}</p>
              <details>
                <summary>Rule conditions</summary>
                <pre>
                  {JSON.stringify(
                    Object.fromEntries(
                      [
                        "event",
                        "image",
                        "command",
                        "target",
                        "details",
                        "service",
                        "parent",
                        "victim",
                        "process",
                        "access",
                        "share",
                        "file",
                        "src",
                      ]
                        .filter((k) => k in m)
                        .map((k) => [k, m[k]]),
                    ),
                    null,
                    2,
                  )}
                </pre>
              </details>
            </section>
          ))}
          {!e.matches.length && <p>Unmapped. {e.unmapped}.</p>}
          <h3>TELEMETRY</h3>
          {Object.entries({
            "Time (UTC)": e.timestamp.replace("T", " "),
            Source: e.source + " · " + e.event,
            Host: e.host,
            User: e.user,
            Process: e.process,
            PID: e.pid,
            Parent: e.parent,
            PPID: e.ppid,
            "Source IP": [e.src, e.sport].filter(Boolean).join(" : "),
            Destination: [e.dst, e.port].filter(Boolean).join(" : "),
            Protocol: e.protocol,
          }).map(
            ([k, v]) =>
              v && (
                <div className="field" key={k}>
                  <span>{k}</span>
                  <code>{v}</code>
                </div>
              ),
          )}
          {e.command && (
            <>
              <h3>COMMAND LINE</h3>
              <pre>{e.command}</pre>
            </>
          )}
        </>
      )}
    </aside>
  );
}
function Workspace({ report }) {
  const { events } = report;
  const [q, search] = useState(""),
    [group, groupBy] = useState(true),
    [tab, view] = useState("chain"),
    [hide, noise] = useState(false),
    [tech, choose] = useState(""),
    [filter, set] = useState(""),
    [id, select] = useState(events.find((e) => e.matches.length)?.id ?? 0);
  const tree = tab === "tree",
    chain = tab === "chain";
  const all = unique(events.flatMap(tactics)).sort(
    (a, b) => Number(a === "Unmapped") - Number(b === "Unmapped"),
  );
  const rows = React.useMemo(
    () =>
      events.filter(
        (e) =>
          (chain ||
            ((tab !== "timeline" || !hide || e.matches.length) &&
              (!filter || tactics(e).includes(filter)))) &&
          [
            e.host,
            e.process,
            e.user,
            e.command,
            e.event,
            e.dst,
            e.src,
            ...e.matches.flatMap((m) => [m.name, m.tech]),
          ]
            .join(" ")
            .toLowerCase()
            .includes(chain ? "" : q.toLowerCase()),
      ),
    [events, q, filter, tab, hide],
  );
  const data = React.useMemo(() => chainData(chain ? rows : []), [rows, chain]);
  const nodes = data.lanes.flatMap((l) => l.nodes);
  const focus =
    nodes.find(
      (n) => n.match.tech === tech && n.events.some((e) => e.id === id),
    ) ||
    nodes.find((n) => n.events.some((e) => e.id === id)) ||
    nodes[0];
  const selected = focus
    ? focus.events.find((e) => e.id === id) || focus.events[0]
    : rows.find((e) => e.id === id) || rows[0];
  const edges = data.lanes.find((l) => l.nodes.includes(focus))?.edges || [];

  const matches = events.flatMap((e) => e.matches);
  return (
    <main>
      <div className="row heading">
        <div>
          <h1>Attack Chain</h1>
          <div className="meta">
            <FileJson />
            {report.filename}
            <Clock3 />
            {events[0].timestamp.slice(0, 10)} · UTC
          </div>
        </div>
        <div className="stats">
          {[
            [events.length, "Event"],
            [unique(events.map((e) => e.host)).length, "Host"],
            [unique(matches.map((m) => m.tech)).length, "Techniques"],
            [events.filter((e) => e.matches.length).length, "Mapped"],
          ].map(([n, k]) => (
            <div key={k}>
              <strong>{n}</strong>
              {k}
            </div>
          ))}
        </div>
      </div>
      <div className={"grid " + (chain ? "chainGrid" : "")}>
        <article>
          <div className="tabs">
            <button
              className={chain ? "active" : ""}
              onClick={() => view("chain")}
            >
              <Activity />
              Attack Chain
            </button>
            <button
              className={tab === "timeline" ? "active" : ""}
              onClick={() => view("timeline")}
            >
              <ListTree />
              Timeline
            </button>
            <button
              className={tree ? "active" : ""}
              onClick={() => view("tree")}
            >
              <Network />
              Process tree
            </button>
          </div>
          {chain ? (
            <Chain
              data={data}
              focus={focus}
              pick={(n) => {
                choose(n.match.tech);
                select(n.events[0].id);
                if (innerWidth <= 850)
                  document.querySelector("aside")?.scrollIntoView();
              }}
            />
          ) : (
            <>
              <div className="tools">
                {!tree && (
                  <button aria-pressed={hide} onClick={() => noise(!hide)}>
                    Hide noise
                  </button>
                )}
                <label>
                  <Search />
                  <input
                    value={q}
                    placeholder="Search process, host or technique"
                    onChange={(e) => search(e.target.value)}
                  />
                </label>
                <select
                  aria-label="Tactic"
                  value={filter}
                  onChange={(e) => set(e.target.value)}
                >
                  <option value="">All tactics</option>
                  {all.map((t) => (
                    <option key={t} value={t}>
                      {title(t)}
                    </option>
                  ))}
                </select>
                {!tree && (
                  <button aria-pressed={group} onClick={() => groupBy(!group)}>
                    <Layers />
                    Group by tactic
                  </button>
                )}
              </div>
              {!rows.length ? (
                <p>No matching events. Change the search or tactic.</p>
              ) : tree ? (
                <Tree rows={rows} selected={selected} select={select} />
              ) : (
                <div className="scroll">
                  <div className="entry labels">
                    <span>TIME UTC</span>
                    <span>PROCESS / HOST</span>
                    <span>TACTIC / TECHNIQUE</span>
                    <span>ID</span>
                  </div>
                  {(group ? (filter ? [filter] : all) : [""]).map((t) => {
                    const list = rows.filter(
                      (e) => !t || tactics(e).includes(t),
                    );
                    return (
                      list.length > 0 && (
                        <React.Fragment key={t}>
                          {t && (
                            <h4>
                              {title(t)} · {list.length}
                            </h4>
                          )}
                          {list.map((e) => (
                            <button
                              key={e.id}
                              className={
                                "entry " + (selected === e ? "chosen" : "")
                              }
                              onClick={() => {
                                select(e.id);
                                if (innerWidth < 850)
                                  document
                                    .querySelector("aside")
                                    .scrollIntoView();
                              }}
                            >
                              <code title={e.timestamp}>{time(e)}</code>
                              <div className="proc">
                                {e.dst ? <Globe /> : <Terminal />}
                                <div>
                                  <strong>{base(e.process) || e.source}</strong>
                                  <small>{e.host || "—"}</small>
                                </div>
                              </div>
                              <div>
                                {e.matches.length ? (
                                  <>
                                    <b
                                      className={
                                        e.matches.some((m) => m.suspicious)
                                          ? "red"
                                          : ""
                                      }
                                    >
                                      {tactics(e).map(title).join(", ")}
                                    </b>
                                    <small>
                                      {e.matches.map((m) => m.tech).join(", ")}
                                    </small>
                                  </>
                                ) : (
                                  <small>Unmapped</small>
                                )}
                              </div>
                              <code>{e.event}</code>
                            </button>
                          ))}
                        </React.Fragment>
                      )
                    );
                  })}
                </div>
              )}
            </>
          )}
        </article>
        {selected && (
          <Detail
            key={tab + selected.id + focus?.match.tech}
            e={selected}
            focus={focus}
            edges={edges}
            select={select}
          />
        )}
      </div>
      <footer>
        Enterprise ATT&CK v{report.version} · {rows.length} of {events.length}{" "}
        events · Confidence describes a behavioral match, not proof of an
        attack.
      </footer>
    </main>
  );
}
function App() {
  const [report, show] = useState(),
    [error, warn] = useState(""),
    [busy, wait] = useState(false);
  const input = useRef();
  async function load(path, file) {
    wait(true);
    warn("");
    try {
      const type = { json: "application/json", csv: "text/csv" }[
        file?.name.split(".").pop().toLowerCase()
      ];
      if (file && (!type || file.size > 5242880))
        throw Error("Choose JSON or CSV up to 5 MiB.");
      const res = await fetch(
        "/api/" + path,
        file
          ? { method: "POST", headers: { "Content-Type": type }, body: file }
          : {},
      );
      const result = await res.json();
      if (!res.ok) throw Error(result.detail);
      show(result ? { ...result, revision: performance.now() } : null);
    } catch (e) {
      warn(e.message);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    load("latest");
  }, []);
  return (
    <>
      <header>
        <nav>
          <div className="brand">
            <Activity />
            Red<span>Trace</span>
          </div>
          <span className="local">
            <Monitor /> Local
          </span>
          {report && (
            <details className="export">
              <summary>
                <Download />
                Export
                <ChevronDown />
              </summary>
              <div>
                {["md", "json"].map((f) => (
                  <button
                    key={f}
                    onClick={(e) => {
                      download(report, f);
                      e.target.closest("details").open = false;
                    }}
                  >
                    {f === "md" ? "Markdown" : "JSON"}
                  </button>
                ))}
              </div>
            </details>
          )}
          <button
            className="primary"
            disabled={busy}
            onClick={() => input.current.click()}
          >
            <Upload />
            Upload log
          </button>
          <input
            hidden
            ref={input}
            type="file"
            accept=".csv,.json"
            onChange={(e) => {
              const f = e.target.files[0];
              if (f) load("upload?filename=" + encodeURIComponent(f.name), f);
              e.target.value = "";
            }}
          />
        </nav>
      </header>
      {(error || busy) && <p role="status">{error || "Reading log…"}</p>}
      {!report && !busy && <main className="emptyStart"><Activity size={42}/><h1>Build an attack chain</h1><p>Upload Sysmon or Windows Security events to trace techniques and process relationships across hosts.</p><button className="primary" onClick={()=>input.current.click()}><Upload/>Choose file</button><small>JSON or CSV · Up to 5 MiB · 5,000 events</small></main>}
      {report && <Workspace key={report.revision} report={report} />}
    </>
  );
}
createRoot(document.getElementById("root")).render(<App />);
