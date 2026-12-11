import "./styles.css";
import { clear, h, icon, plural, type IconName } from "./dom";
import { client, go, state, subscribe, update, type View } from "./store";
import { findingsView } from "./views/findings";
import { destroyGraph, graphView } from "./views/graph";
import { historyView, refreshHistory } from "./views/history";
import { checkModel, modelView } from "./views/model";
import { scanView } from "./views/scan";

const NAV: { group: string; items: { id: View; label: string; icon: IconName }[] }[] = [
  {
    group: "Model",
    items: [
      { id: "model", label: "Model specification", icon: "spec" },
      { id: "scan", label: "Scan settings", icon: "scan" },
    ],
  },
  {
    group: "Results",
    items: [
      { id: "findings", label: "Phantom states", icon: "ghost" },
      { id: "graph", label: "Attack graph", icon: "graph" },
    ],
  },
  { group: "History", items: [{ id: "history", label: "Past scans", icon: "clock" }] },
];

const TITLES: Record<View, string> = {
  model: "Model specification",
  scan: "Scan settings",
  findings: "Phantom states",
  graph: "Attack graph",
  history: "Past scans",
};

function sidebar(): HTMLElement {
  const count = state.report?.summary.findings;
  return h(
    "nav",
    { class: "side", "aria-label": "Sections" },
    h(
      "a",
      { class: "brand", href: "#model" },
      h("span", { class: "mark", "aria-hidden": "true" }),
      h("span", { class: "brand-text" }, h("strong", {}, "Phantom State"), h("small", {}, "State-space security verification")),
    ),
    NAV.map((g) =>
      h(
        "div",
        { class: "nav-group" },
        h("p", { class: "nav-label" }, g.group),
        h(
          "ul",
          {},
          g.items.map((it) =>
            h(
              "li",
              {},
              h(
                "a",
                { href: `#${it.id}`, class: state.view === it.id ? "on" : "", "aria-current": state.view === it.id ? "page" : undefined },
                icon(it.icon),
                h("span", {}, it.label),
                it.id === "findings" && count !== undefined ? h("span", { class: `count ${count ? "bad" : "good"}` }, String(count)) : null,
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

function topbar(): HTMLElement {
  const name = state.report?.model.name ?? state.summary?.name;
  const n = state.report?.summary.findings;
  const critical = state.report?.summary.by_risk.critical ?? 0;
  return h(
    "header",
    { class: "topbar" },
    h(
      "p",
      { class: "crumbs" },
      name ? [h("span", {}, name), h("span", { class: "sep", "aria-hidden": "true" }, "/")] : null,
      h("strong", {}, TITLES[state.view]),
    ),
    h("span", { class: "grow" }),
    n !== undefined
      ? h(
          "a",
          { href: "#findings", class: `pill ${n ? "bad" : "good"}` },
          h("i", { class: "dot", "aria-hidden": "true" }),
          n ? `${plural(n, "phantom state")} found${critical ? `, ${critical} critical` : ""}` : "No phantom states found",
        )
      : null,
    h(
      "p",
      { class: `pill engine-pill ${state.online ? "up" : state.online === false ? "down" : ""}`, role: "status" },
      h("i", { class: "dot", "aria-hidden": "true" }),
      state.online === null ? "Connecting to the engine" : state.online ? `Engine ${state.version} connected` : "Engine offline: start it with phantom serve",
    ),
  );
}

const root = document.getElementById("app")!;
let lastView: View | null = null;

function render(): void {
  if (lastView === "graph" && state.view !== "graph") destroyGraph();
  lastView = state.view;
  const scrollY = window.scrollY;
  clear(root);
  const views: Record<View, () => HTMLElement> = {
    model: modelView,
    scan: scanView,
    findings: findingsView,
    graph: graphView,
    history: historyView,
  };
  root.append(sidebar(), h("div", { class: "frame" }, topbar(), h("main", { id: "main", tabindex: "-1" }, views[state.view]())));
  window.scrollTo(0, scrollY);
}

function fromHash(): View {
  const v = location.hash.replace("#", "") as View;
  return ["model", "scan", "findings", "graph", "history"].includes(v) ? v : "model";
}

window.addEventListener("hashchange", () => {
  const v = fromHash();
  if (v !== state.view) {
    update({ view: v });
    window.scrollTo(0, 0);
  }
  if (v === "history") void refreshHistory();
});

subscribe(render);

async function boot(): Promise<void> {
  update({ view: fromHash() });
  try {
    const hlth = await client.health();
    const examples = await client.examples();
    const first = examples.find((e) => e.id === "confused-deputy-cache") ?? examples[0];
    update({ online: true, version: hlth.version, examples, exampleId: first?.id ?? "", source: first?.source ?? state.source });
    if (first) await checkModel();
    if (state.view === "history") await refreshHistory();
    // shareable link to a stored scan: /?scan=<id>#findings
    const scanId = new URLSearchParams(location.search).get("scan");
    if (scanId) {
      const s = await client.getScan(scanId);
      if (s.report) update({ scan: s, report: s.report, selected: s.report.findings[0]?.id ?? null });
    }
  } catch {
    update({ online: false });
  }
}

void boot();
export { go };
