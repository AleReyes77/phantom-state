import { PhantomApiError } from "@phantom-state/sdk";
import { h, plural } from "../dom";
import { client, go, state, update } from "../store";

async function check(): Promise<void> {
  try {
    const r = await client.validate(state.source);
    update({ summary: r.summary, modelError: null });
  } catch (e) {
    if (e instanceof PhantomApiError && e.status === 422) {
      const d = (e.detail as { message?: string; line?: number; col?: number; path?: string; hint?: string } | undefined) ?? {};
      update({ summary: null, modelError: { message: d.message ?? e.message, line: d.line, col: d.col, path: d.path, hint: d.hint } });
    } else {
      update({ summary: null, modelError: { message: e instanceof Error ? e.message : String(e) } });
    }
  }
}

function pickExample(id: string): void {
  const ex = state.examples.find((x) => x.id === id);
  if (!ex) return;
  update({ exampleId: id, source: ex.source, summary: null, modelError: null });
  void check();
}

function editor(): HTMLElement {
  const lines = state.source.split("\n").length;
  const bad = state.modelError?.line ?? null;
  const gutter = h(
    "pre",
    { class: "gutter", "aria-hidden": "true" },
    ...Array.from({ length: lines }, (_, i) => h("span", { class: i + 1 === bad ? "bad" : "" }, String(i + 1), "\n")),
  );
  const area = h("textarea", {
    class: "code",
    spellcheck: "false",
    autocapitalize: "off",
    autocomplete: "off",
    "aria-label": "Model source (YAML)",
    oninput: (e: Event) => {
      const t = e.target as HTMLTextAreaElement;
      state.source = t.value;
      const n = t.value.split("\n").length;
      if (gutter.childElementCount !== n) {
        gutter.replaceChildren(...Array.from({ length: n }, (_, i) => h("span", {}, String(i + 1), "\n")));
      }
    },
    onscroll: (e: Event) => {
      gutter.scrollTop = (e.target as HTMLTextAreaElement).scrollTop;
    },
    onkeydown: (e: Event) => {
      const k = e as KeyboardEvent;
      if (k.key === "Tab") {
        k.preventDefault();
        const t = k.target as HTMLTextAreaElement;
        t.setRangeText("  ", t.selectionStart, t.selectionEnd, "end");
        state.source = t.value;
      }
      if ((k.ctrlKey || k.metaKey) && k.key === "Enter") void check();
    },
  });
  area.value = state.source;
  return h("div", { class: "editor" }, gutter, area);
}

function summaryPanel(): HTMLElement {
  const err = state.modelError;
  if (err) {
    return h(
      "aside",
      { class: "panel error-panel", role: "alert" },
      h("h3", {}, "The model does not load"),
      h("p", {}, err.message),
      err.path ? h("p", { class: "muted" }, `In ${err.path}${err.line ? `, line ${err.line}` : ""}.`) : null,
      err.hint ? h("p", { class: "hint" }, err.hint) : null,
    );
  }
  const s = state.summary;
  if (!s) {
    return h(
      "aside",
      { class: "panel quiet" },
      h("h3", {}, "Nothing checked yet"),
      h("p", { class: "muted" }, "Check the model to see how big its state space is and how it will be split for exploration."),
    );
  }
  const sec = s.security;
  return h(
    "aside",
    { class: "panel" },
    h("h3", {}, s.name),
    s.description ? h("p", { class: "muted" }, s.description) : null,
    h(
      "dl",
      { class: "facts" },
      sec ? [h("dt", {}, "System"), h("dd", {}, `${plural(sec.services ?? 0, "service")}, ${plural(sec.endpoints ?? 0, "endpoint")}, ${plural(sec.roles ?? 0, "role")}, ${plural(sec.users ?? 0, "user")}`)] : null,
      h("dt", {}, "State"),
      h("dd", {}, `${plural(s.slots, "concrete variable")}, about 10`, h("sup", {}, String(s.state_space_log10)), " states"),
      h("dt", {}, "Transitions"),
      h("dd", {}, `${plural(s.rules.length, "rule")} expanded into ${plural(s.ground_actions, "concrete action")}`),
      h("dt", {}, "Checks"),
      h("dd", {}, `${plural(s.invariants.length, "invariant")}, ${plural(s.obligations, "obligation")}`),
      h("dt", {}, "Slices"),
      h("dd", {}, `${plural(s.slices, "independent slice")}, the largest with ${plural(s.largest_slice_slots, "variable")}`),
    ),
    h("h4", {}, "Invariants"),
    h(
      "ul",
      { class: "plain" },
      s.invariants.map((i) => h("li", {}, h("code", {}, i.name), h("span", { class: `sev ${i.severity}` }, i.severity))),
    ),
    s.warnings.length ? [h("h4", {}, "Warnings"), h("ul", { class: "warnings" }, s.warnings.map((w) => h("li", {}, w)))] : null,
    h("button", { class: "primary", onclick: () => go("scan") }, "Set up the scan"),
  );
}

export function modelView(): HTMLElement {
  const select = h(
    "select",
    { "aria-label": "Example model", onchange: (e: Event) => pickExample((e.target as HTMLSelectElement).value) },
    h("option", { value: "" }, state.examples.length ? "Load an example…" : "No examples available"),
    ...state.examples.map((ex) => h("option", { value: ex.id, selected: ex.id === state.exampleId }, ex.name)),
  );
  const file = h("input", {
    type: "file",
    accept: ".yaml,.yml,.json",
    class: "visually-hidden",
    id: "model-file",
    onchange: async (e: Event) => {
      const f = (e.target as HTMLInputElement).files?.[0];
      if (!f) return;
      update({ source: await f.text(), exampleId: "", summary: null, modelError: null });
      void check();
    },
  });
  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head" },
      h("h1", {}, "Describe the system"),
      h(
        "p",
        { class: "lede" },
        "Write who the users are, what each service may do and how requests travel between them. PHANTOM STATE turns it into a state machine and searches it for states that should never exist.",
      ),
    ),
    h(
      "div",
      { class: "toolbar" },
      select,
      file,
      h("label", { for: "model-file", class: "button" }, "Open a file"),
      h("span", { class: "grow" }),
      h("button", { class: "primary", onclick: () => void check(), disabled: !state.online, title: "Ctrl+Enter" }, "Check model"),
    ),
    h("div", { class: "split" }, editor(), summaryPanel()),
  );
}

export { check as checkModel, pickExample };
