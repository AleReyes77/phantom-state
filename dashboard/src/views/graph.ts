import cytoscape from "cytoscape";
import { h } from "../dom";
import { go, state, update } from "../store";

let cy: cytoscape.Core | null = null;

const COLORS = {
  ink: "#18212e",
  paper: "#f4f7f4",
  rule: "#9aa79f",
  phantom: "#c8186e",
  proof: "#0b7a66",
  choke: "#b7790b",
  trace: "#2b4c7e",
};

export function destroyGraph(): void {
  cy?.destroy();
  cy = null;
}

export function graphView(): HTMLElement {
  const r = state.report;
  if (!r) {
    return h(
      "section",
      { class: "view" },
      h("header", { class: "view-head" }, h("h1", {}, "No attack graph yet"), h("p", { class: "lede" }, "The graph shows every attack path found by the last scan.")),
      h("button", { class: "primary", onclick: () => go("scan") }, "Set up a scan"),
    );
  }
  const info = h("p", { class: "graph-info muted" }, "Select a state or a step to see what it means.");
  const box = h("div", { class: "graph", role: "img", "aria-label": `Attack graph with ${r.graph.nodes.length} states` });
  queueMicrotask(() => {
    destroyGraph();
    if (!box.isConnected) return;
    cy = cytoscape({
      container: box,
      elements: [
        ...r.graph.nodes.map((n) => ({ data: { id: n.id, label: n.label, kind: n.kind, choke: n.chokepoint ? 1 : 0, findings: (n.findings ?? []).join(", ") } })),
        ...r.graph.edges.map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target, label: e.label, findings: e.findings.join(", ") } })),
      ],
      layout: { name: "breadthfirst", directed: true, roots: ["s0"], spacingFactor: 1.15, padding: 24 },
      wheelSensitivity: 0.25,
      style: [
        {
          selector: "node",
          style: {
            shape: "round-rectangle",
            width: 168,
            height: 44,
            "background-color": COLORS.paper,
            "border-width": 1.5,
            "border-color": COLORS.rule,
            label: "data(label)",
            "font-family": "Cascadia Code, Consolas, monospace",
            "font-size": 9,
            color: COLORS.ink,
            "text-wrap": "ellipsis",
            "text-max-width": "156px",
            "text-valign": "center",
          },
        },
        { selector: "node[kind = 'initial']", style: { "border-color": COLORS.proof, "border-width": 2.5, label: "start" } },
        { selector: "node[choke = 1]", style: { "border-color": COLORS.choke, "border-width": 3 } },
        { selector: "node[kind = 'phantom']", style: { "background-color": "#fbe3ee", "border-color": COLORS.phantom, "border-width": 3, color: "#5c0a33" } },
        {
          selector: "edge",
          style: {
            width: 1.4,
            "line-color": COLORS.trace,
            "target-arrow-color": COLORS.trace,
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            "arrow-scale": 0.8,
            opacity: 0.75,
          },
        },
        { selector: ":selected", style: { "overlay-color": COLORS.phantom, "overlay-opacity": 0.12, "overlay-padding": 6 } },
      ],
    });
    cy.on("tap", "node", (ev) => {
      const d = ev.target.data() as { label: string; kind: string; findings: string; choke: number };
      const what = d.kind === "initial" ? "The initial state." : d.kind === "phantom" ? `Phantom state for ${d.findings}.` : d.choke ? "A chokepoint: every path to the phantom state passes here." : "An intermediate state.";
      info.replaceChildren(h("strong", {}, what), " ", d.kind === "initial" ? "" : `Changed: ${d.label}`);
    });
    cy.on("tap", "edge", (ev) => {
      const d = ev.target.data() as { label: string; findings: string };
      info.replaceChildren(h("strong", {}, d.label), ` is used by ${d.findings}.`);
      const first = d.findings.split(", ")[0];
      if (first) state.selected = first;
    });
  });
  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head" },
      h("h1", {}, "Attack graph"),
      h("p", { class: "lede" }, "Every path from the initial state to a phantom state found by the scan, merged where paths share a state."),
    ),
    h(
      "ul",
      { class: "legend" },
      h("li", { class: "initial" }, "Initial state"),
      h("li", { class: "choke" }, "Chokepoint"),
      h("li", { class: "phantom" }, "Phantom state"),
    ),
    box,
    info,
    h(
      "div",
      { class: "toolbar" },
      h("button", { onclick: () => cy?.fit(undefined, 24) }, "Fit to screen"),
      h(
        "button",
        {
          onclick: () => {
            update({});
            go("findings");
          },
        },
        "Back to the phantom states",
      ),
    ),
  );
}
