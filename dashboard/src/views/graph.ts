import cytoscape from "cytoscape";
import type { Finding } from "@phantom-state/sdk";
import { h, icon, plural, tile } from "../dom";
import { go, state } from "../store";

let cy: cytoscape.Core | null = null;

/* Same inks as styles.css. Fills stay see-through; only borders carry full colour. */
const C = {
  bg: "#0e1522",
  text: "#c4cedd",
  phantom: "#ec8ea3",
  proof: "#7fcbb2",
  choke: "#ddbb7e",
  trace: "#93ace8",
};

/** "a[x, y]=1, b=2" becomes ["a[x, y]=1", "b=2"]: split on the commas outside brackets. */
function changesOf(label: string): string[] {
  return label.split(/,\s*(?![^[\]]*\])/).filter(Boolean);
}

function shortLabel(label: string): string {
  const parts = changesOf(label);
  return parts.length > 1 ? `${parts[0]} +${parts.length - 1}` : (parts[0] ?? label);
}

export function destroyGraph(): void {
  cy?.destroy();
  cy = null;
}

function emptyView(): HTMLElement {
  return h(
    "section",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", {}, "No attack graph yet"), h("p", { class: "lede" }, "The graph shows every attack path found by the last scan.")),
    h("button", { class: "primary", onclick: () => go("scan") }, icon("scan", 16), "Set up a scan"),
  );
}

export function graphView(): HTMLElement {
  const r = state.report;
  if (!r) return emptyView();
  const nodes = r.graph.nodes;
  const edges = r.graph.edges;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const phantoms = nodes.filter((n) => n.kind === "phantom").length;
  const chokes = nodes.filter((n) => n.chokepoint);
  const pathsThrough = (id: string): number => new Set(edges.filter((e) => e.target === id).flatMap((e) => e.findings)).size;
  const findings = [...r.findings].sort((a, b) => b.risk.score - a.risk.score);

  const info = h("div", { class: "graph-info", "aria-live": "polite" }, h("p", { class: "muted small" }, "Select a state, a step or an attack path."));
  const box = h("div", { class: "graph", role: "img", "aria-label": `Attack graph with ${plural(nodes.length, "state")} and ${plural(edges.length, "step")}` });
  const pathList = h("ul", { class: "paths" });

  function markPath(id: string | null): void {
    for (const b of pathList.querySelectorAll("button")) {
      const on = b.dataset.finding === id;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    }
    if (!cy) return;
    cy.elements().removeClass("dim path");
    if (!id) return;
    const steps = cy.edges().filter((e) => String(e.data("findings")).split(", ").includes(id));
    cy.elements().not(steps.union(steps.connectedNodes())).addClass("dim");
    steps.addClass("path");
  }

  function showNode(id: string): void {
    const n = byId.get(id);
    if (!n) return;
    const title = n.kind === "initial" ? "Initial state" : n.kind === "phantom" ? "Phantom state" : n.chokepoint ? "Chokepoint" : "Intermediate state";
    const what =
      n.kind === "initial"
        ? "Where every attack path starts: nobody has done anything yet."
        : n.kind === "phantom"
          ? `A state that should never exist. Reached by ${(n.findings ?? []).join(", ")}.`
          : n.chokepoint
            ? "Every attack path to a phantom state passes through here, so blocking it cuts them all."
            : `A state on the way, ${plural(n.depth, "step")} from the start.`;
    info.replaceChildren(
      h("h3", { class: `info-title ${n.kind} ${n.chokepoint ? "choke" : ""}` }, title),
      h("p", { class: "small" }, what),
      ...(n.kind === "initial" ? [] : [h("ul", { class: "changes" }, changesOf(n.label).map((c) => h("li", {}, h("code", {}, c))))]),
    );
  }

  function focusNode(id: string): void {
    if (!cy) return;
    cy.elements().unselect();
    const el = cy.getElementById(id);
    el.select();
    cy.center(el);
    showNode(id);
  }

  function pickPath(f: Finding): void {
    state.selected = f.id;
    markPath(f.id);
    info.replaceChildren(
      h("h3", { class: "info-title phantom" }, f.id),
      h("p", { class: "small" }, f.title),
      h("p", { class: "muted small" }, `${plural(f.depth, "step")}, risk ${f.risk.score.toFixed(1)}.`),
      h("button", { class: "small-button", onclick: () => go("findings") }, "Open the details"),
    );
  }

  pathList.append(
    ...findings.map((f) =>
      h(
        "li",
        {},
        h(
          "button",
          { class: "finding", "data-finding": f.id, "aria-pressed": "false", onclick: () => pickPath(f) },
          h("span", { class: `score ${f.risk.label}` }, f.risk.score.toFixed(1)),
          h("span", { class: "t" }, f.title),
          h("span", { class: "m" }, `${f.id}, ${plural(f.depth, "step")}`),
        ),
      ),
    ),
  );

  queueMicrotask(() => {
    destroyGraph();
    if (!box.isConnected) return;
    // breadthfirst lays a tree out top-down: give it a box shaped like the
    // canvas turned sideways, then rotate the result so each path reads left
    // to right. Steps stay at least 200 px apart so labels never collide.
    const levels = new Map<number, number>();
    for (const n of nodes) levels.set(n.depth, (levels.get(n.depth) ?? 0) + 1);
    const depth = Math.max(0, ...nodes.map((n) => n.depth)) + 1;
    const breadth = Math.max(1, ...levels.values());
    const across = Math.max((depth - 1) * 200, box.clientWidth - 140);
    const down = Math.max(breadth * 64, Math.min(box.clientHeight - 140, breadth * 150));
    cy = cytoscape({
      container: box,
      elements: [
        ...nodes.map((n) => ({
          data: { id: n.id, short: n.kind === "initial" ? "start" : shortLabel(n.label), kind: n.kind, choke: n.chokepoint ? 1 : 0, findings: (n.findings ?? []).join(", ") },
        })),
        ...edges.map((e, i) => ({
          data: { id: `e${i}`, source: e.source, target: e.target, label: e.label, findings: e.findings.join(", "), toPhantom: byId.get(e.target)?.kind === "phantom" ? 1 : 0 },
        })),
      ],
      layout: {
        name: "breadthfirst",
        directed: true,
        roots: ["s0"],
        boundingBox: { x1: 0, y1: 0, w: down, h: across },
        transform: (_node: unknown, p: { x: number; y: number }) => ({ x: p.y, y: p.x }),
        fit: true,
        padding: 70,
      } as cytoscape.LayoutOptions,
      minZoom: 0.2,
      maxZoom: 2,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: "node",
          style: {
            shape: "ellipse",
            width: 24,
            height: 24,
            "background-color": C.trace,
            "background-opacity": 0.2,
            "border-width": 1.5,
            "border-color": C.trace,
            "border-opacity": 0.75,
            label: "data(short)",
            color: C.text,
            "font-family": "Segoe UI, system-ui, sans-serif",
            "font-size": 11,
            "text-valign": "bottom",
            "text-margin-y": 7,
            "text-wrap": "ellipsis",
            "text-max-width": "180px",
            "text-outline-color": C.bg,
            "text-outline-width": 3,
            "text-outline-opacity": 0.9,
          },
        },
        { selector: "node[kind = 'initial']", style: { shape: "round-rectangle", width: 30, height: 30, "background-color": C.proof, "border-color": C.proof } },
        { selector: "node[choke = 1]", style: { shape: "diamond", width: 32, height: 32, "background-color": C.choke, "background-opacity": 0.22, "border-color": C.choke } },
        {
          selector: "node[kind = 'phantom']",
          style: { shape: "hexagon", width: 34, height: 34, "background-color": C.phantom, "background-opacity": 0.26, "border-color": C.phantom, "border-width": 2, color: "#f2c6d0" },
        },
        { selector: "node:selected", style: { "border-width": 3, "border-opacity": 1, "background-opacity": 0.42 } },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": C.trace,
            "target-arrow-color": C.trace,
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.75,
            "curve-style": "bezier",
            opacity: 0.5,
            "font-size": 10,
            color: C.text,
            "text-rotation": "autorotate",
            "text-outline-color": C.bg,
            "text-outline-width": 3,
          },
        },
        { selector: "edge[toPhantom = 1]", style: { "line-color": C.phantom, "target-arrow-color": C.phantom } },
        { selector: "edge:selected, edge.path", style: { label: "data(label)", width: 2.4, opacity: 0.95 } },
        { selector: ".dim", style: { opacity: 0.14 } },
        { selector: ":selected", style: { "overlay-opacity": 0 } },
      ],
    });
    cy.on("tap", "node", (ev) => showNode(ev.target.id() as string));
    cy.on("tap", "edge", (ev) => {
      const d = ev.target.data() as { label: string; findings: string };
      const first = d.findings.split(", ")[0];
      if (first) state.selected = first;
      info.replaceChildren(h("h3", { class: "info-title" }, "Step"), h("p", {}, h("code", {}, d.label)), h("p", { class: "small muted" }, `Used by ${d.findings}.`));
    });
    cy.on("tap", (ev) => {
      if (ev.target === cy) markPath(null);
    });
  });

  const zoomBy = (k: number): void => {
    if (cy) cy.zoom({ level: cy.zoom() * k, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  };

  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head row" },
      h(
        "div",
        {},
        h("h1", {}, "Attack graph"),
        h("p", { class: "lede" }, "Every path from the initial state to a phantom state found by the scan, merged where paths share a state."),
      ),
      h("button", { onclick: () => go("findings") }, icon("back", 16), "Back to the phantom states"),
    ),
    h(
      "div",
      { class: "graph-layout" },
      h(
        "div",
        { class: "graph-wrap" },
        box,
        h(
          "ul",
          { class: "legend", "aria-label": "Legend" },
          h("li", { class: "initial" }, "Initial state"),
          h("li", { class: "state" }, "State"),
          h("li", { class: "choke" }, "Chokepoint"),
          h("li", { class: "phantom" }, "Phantom state"),
        ),
        h(
          "div",
          { class: "graph-tools" },
          h("button", { class: "icon-button", "aria-label": "Zoom in", title: "Zoom in", onclick: () => zoomBy(1.25) }, icon("plus", 18)),
          h("button", { class: "icon-button", "aria-label": "Zoom out", title: "Zoom out", onclick: () => zoomBy(0.8) }, icon("minus", 18)),
          h("button", { class: "icon-button", "aria-label": "Fit to screen", title: "Fit to screen", onclick: () => cy?.fit(undefined, 70) }, icon("fit", 18)),
          h("button", { class: "icon-button", "aria-label": "Show every path", title: "Show every path", onclick: () => markPath(null) }, icon("reset", 18)),
        ),
      ),
      h(
        "aside",
        { class: "graph-side" },
        h(
          "div",
          { class: "tiles two" },
          tile("States", nodes.length),
          tile("Steps", edges.length),
          tile("Phantom states", phantoms, null, phantoms ? "bad" : "good"),
          tile("Chokepoints", chokes.length, null, chokes.length ? "warn" : ""),
        ),
        h("section", { class: "panel side-block" }, h("h2", {}, "Selection"), info),
        chokes.length
          ? h(
              "section",
              { class: "panel side-block" },
              h("h2", {}, "Chokepoints"),
              h("p", { class: "muted small" }, "Blocking one of these cuts every attack path that passes through it."),
              h(
                "ul",
                { class: "rank" },
                chokes.map((c) =>
                  h(
                    "li",
                    {},
                    h(
                      "button",
                      { class: "rank-row", title: c.label, onclick: () => focusNode(c.id) },
                      h("span", { class: "rank-name" }, shortLabel(c.label)),
                      h("span", { class: "rank-n" }, plural(pathsThrough(c.id), "path")),
                    ),
                  ),
                ),
              ),
            )
          : null,
        h("section", { class: "panel side-block" }, h("h2", {}, "Attack paths"), h("p", { class: "muted small" }, "Pick one to light up its steps on the graph."), pathList),
      ),
    ),
  );
}
