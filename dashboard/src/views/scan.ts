import type { EngineName } from "@phantom-state/sdk";
import { h, icon } from "../dom";
import { client, go, state, update } from "../store";

const ENGINES: { id: EngineName; name: string; what: string }[] = [
  {
    id: "explicit",
    name: "Exhaustive search",
    what: "Visits every reachable state, slice by slice, in order of distance. Finds the shortest attack and proves invariants when a slice is fully explored.",
  },
  {
    id: "symbolic",
    name: "Z3 solver",
    what: "Encodes the transitions as logic and asks the SMT solver for a violating path. Also tries k-induction to prove invariants for paths of any length.",
  },
  {
    id: "fuzz",
    name: "Property-based testing",
    what: "Runs thousands of random action sequences with Hypothesis and shrinks any failure to a minimal one. Useful when the model is too big to exhaust.",
  },
];

export async function runScan(): Promise<void> {
  update({ running: true, runError: null, scan: null });
  try {
    const started = await client.scan({ source: state.source }, state.options);
    const done = await client.waitForScan(started.id, { onProgress: (s) => update({ scan: s }) });
    if (done.status === "failed" || !done.report) {
      update({ running: false, runError: done.error ?? "The scan failed." });
      return;
    }
    update({ running: false, scan: done, report: done.report, selected: done.report.findings[0]?.id ?? null });
    go("findings");
  } catch (e) {
    update({ running: false, runError: e instanceof Error ? e.message : String(e) });
  }
}

function numberField(label: string, key: "max_states" | "bmc_depth" | "fuzz_examples" | "time_budget", min: number, max: number, help: string): HTMLElement {
  const id = `opt-${key}`;
  return h(
    "div",
    { class: "field" },
    h("label", { for: id }, label),
    h("input", {
      id,
      type: "number",
      min,
      max,
      value: state.options[key],
      onchange: (e: Event) => {
        const v = Number((e.target as HTMLInputElement).value);
        if (Number.isFinite(v)) state.options[key] = Math.min(max, Math.max(min, v));
      },
    }),
    h("small", {}, help),
  );
}

function progress(): HTMLElement | null {
  if (!state.running && !state.runError) return null;
  if (state.runError) return h("div", { class: "panel error-panel", role: "alert" }, h("h2", {}, "The scan did not finish"), h("p", {}, state.runError));
  const p = state.scan?.progress;
  const stage = p?.stage ?? state.scan?.status ?? "starting";
  const label: Record<string, string> = {
    queued: "Waiting for a free worker",
    starting: "Sending the model",
    running: "Grounding the model",
    grounding: "Grounding the model",
    explicit: "Exploring states",
    symbolic: "Asking Z3",
    fuzz: "Running random sequences",
  };
  return h(
    "div",
    { class: "progress", role: "status", "aria-live": "polite" },
    h("span", {}, label[stage] ?? stage),
    h("div", { class: "bar" }, h("i", { style: `width:${Math.round((p?.fraction ?? 0.05) * 100)}%` })),
  );
}

export function scanView(): HTMLElement {
  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head" },
      h("h1", {}, "Choose how to search"),
      h("p", { class: "lede" }, "The three engines answer the same question in different ways. Leave all three on: when they agree you can trust the answer, and any disagreement is reported."),
    ),
    h(
      "div",
      { class: "engines" },
      ENGINES.map((e) =>
        h(
          "label",
          { class: "engine" },
          h("input", {
            type: "checkbox",
            checked: state.options.engines.includes(e.id),
            onchange: (ev: Event) => {
              const on = (ev.target as HTMLInputElement).checked;
              const set = new Set(state.options.engines);
              if (on) set.add(e.id);
              else set.delete(e.id);
              state.options.engines = ENGINES.map((x) => x.id).filter((x) => set.has(x));
            },
          }),
          h("strong", {}, e.name),
          h("span", {}, e.what),
        ),
      ),
    ),
    h(
      "div",
      { class: "panel fields" },
      numberField("States per slice", "max_states", 100, 1_000_000, "Exhaustive search stops a slice after this many states."),
      numberField("Solver depth", "bmc_depth", 0, 60, "How many steps Z3 unrolls."),
      numberField("Random sequences", "fuzz_examples", 1, 20_000, "Per invariant, before shrinking."),
      numberField("Time budget (s)", "time_budget", 5, 300, "For the whole scan."),
      h(
        "label",
        { class: "field check" },
        h("input", { type: "checkbox", checked: state.options.slicing, onchange: (e: Event) => (state.options.slicing = (e.target as HTMLInputElement).checked) }),
        h("span", {}, "Split the model into independent slices (cone of influence). Turn it off only to compare."),
      ),
    ),
    h(
      "div",
      { class: "toolbar" },
      h(
        "button",
        { class: "primary big", onclick: () => void runScan(), disabled: state.running || !state.online || !state.source.trim() || state.options.engines.length === 0 },
        icon("play", 18),
        state.running ? "Scanning…" : "Run the scan",
      ),
      state.online === false ? h("span", { class: "muted" }, "The engine is offline. Start it with phantom serve.") : null,
    ),
    progress(),
  );
}
