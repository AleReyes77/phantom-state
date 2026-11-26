import "./styles.css";
import { clear, h } from "./dom";
import { client, go, state, subscribe, update, type View } from "./store";
import { findingsView } from "./views/findings";
import { destroyGraph, graphView } from "./views/graph";
import { historyView, refreshHistory } from "./views/history";
import { checkModel, modelView } from "./views/model";
import { scanView } from "./views/scan";

const STEPS: { id: View; label: string }[] = [
  { id: "model", label: "Model" },
  { id: "scan", label: "Scan" },
  { id: "findings", label: "Phantom states" },
  { id: "graph", label: "Attack graph" },
];

function rail(): HTMLElement {
  const count = state.report?.summary.findings;
  return h(
    "nav",
    { class: "rail", "aria-label": "Sections" },
    h("a", { class: "brand", href: "#model", "aria-label": "PHANTOM STATE" }, h("span", { class: "mark", "aria-hidden": "true" }), h("span", {}, "Phantom", h("br"), "State")),
    h(
      "ol",
      {},
      STEPS.map((s, i) =>
        h(
          "li",
          {},
          h(
            "a",
            { href: `#${s.id}`, class: state.view === s.id ? "on" : "", "aria-current": state.view === s.id ? "page" : undefined },
            h("span", { class: "n" }, String(i + 1)),
            h("span", {}, s.label),
            s.id === "findings" && count !== undefined ? h("span", { class: `count ${count ? "bad" : "good"}` }, String(count)) : null,
          ),
        ),
      ),
    ),
    h("a", { href: "#history", class: `aside-link ${state.view === "history" ? "on" : ""}` }, "Past scans"),
    h(
      "p",
      { class: `engine-status ${state.online ? "up" : state.online === false ? "down" : ""}` },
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
  root.append(rail(), h("main", { id: "main", tabindex: "-1" }, views[state.view]()));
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
