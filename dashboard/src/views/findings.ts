import type { Finding, ReportFormat, ScanReport, Verdict } from "@phantom-state/sdk";
import { download, fmt, h, plural } from "../dom";
import { client, go, state, update } from "../store";

const VERDICT_TEXT: Record<Verdict["status"], string> = {
  violated: "violated",
  proved: "proved",
  bounded: "not violated within bounds",
  unknown: "unknown",
};

export function loadReportFile(file: File): void {
  void file.text().then((text) => {
    try {
      const data = JSON.parse(text) as ScanReport;
      if (!Array.isArray(data.findings) || !Array.isArray(data.verdicts) || !data.model) throw new Error("not a PHANTOM STATE report");
      update({ report: data, scan: null, selected: data.findings[0]?.id ?? null });
      go("findings");
    } catch (e) {
      alert(`This file is not a PHANTOM STATE JSON report (${e instanceof Error ? e.message : String(e)}).`);
    }
  });
}

export function openReportButton(): HTMLElement[] {
  const input = h("input", {
    type: "file",
    accept: ".json",
    id: "report-file",
    class: "visually-hidden",
    onchange: (e: Event) => {
      const f = (e.target as HTMLInputElement).files?.[0];
      if (f) loadReportFile(f);
    },
  });
  return [input, h("label", { for: "report-file", class: "button" }, "Open a JSON report")];
}

function empty(): HTMLElement {
  return h(
    "section",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", {}, "No scan yet"), h("p", { class: "lede" }, "Run a scan, or open a report saved with phantom scan model.yaml -f json -o report.json.")),
    h("div", { class: "toolbar" }, h("button", { class: "primary", onclick: () => go("scan") }, "Set up a scan"), ...openReportButton()),
  );
}

function verdictTable(r: ScanReport): HTMLElement {
  return h(
    "table",
    { class: "verdicts" },
    h("thead", {}, h("tr", {}, h("th", {}, "Invariant"), h("th", {}, "Result"), h("th", { class: "num" }, "Instances"), h("th", {}, "Decided by"))),
    h(
      "tbody",
      {},
      r.verdicts.map((v) =>
        h(
          "tr",
          {},
          h("td", {}, h("code", {}, v.invariant), h("div", { class: "muted small" }, v.description)),
          h("td", {}, h("span", { class: `verdict ${v.status}` }, VERDICT_TEXT[v.status])),
          h("td", { class: "num" }, `${v.obligations.violated} of ${v.obligations.total} broken`),
          h("td", { class: "small" }, Object.entries(v.methods).map(([k, n]) => h("div", {}, `${k} (${n})`))),
        ),
      ),
    ),
  );
}

function strip(f: Finding): HTMLElement {
  return h(
    "ol",
    { class: "strip" },
    f.trace.map((s, i) =>
      h(
        "li",
        { class: [i === f.trace.length - 1 ? "phantom" : "", s.chokepoint ? "choke" : "", s.actor === "environment" ? "env" : ""].join(" ").trim() },
        h("span", { class: "n", "aria-hidden": "true" }, String(s.step)),
        h(
          "div",
          { class: "what" },
          h("p", {}, s.description),
          s.chokepoint ? h("p", { class: "tag choke-tag" }, "Every attack path to this state passes here") : null,
          s.actor === "environment" ? h("p", { class: "tag" }, "Not under the attacker's control") : null,
          h(
            "ul",
            { class: "changes" },
            s.changes.map((c) => h("li", { class: c.ghost ? "ghost" : "" }, h("code", {}, c.var), " becomes ", h("code", {}, fmt(c.to)))),
          ),
        ),
      ),
    ),
  );
}

function detail(f: Finding): HTMLElement {
  return h(
    "article",
    { class: "detail", "aria-live": "polite" },
    h(
      "header",
      {},
      h("p", { class: `risk ${f.risk.label}` }, h("b", {}, f.risk.score.toFixed(1)), ` ${f.risk.label} risk`),
      h("h2", {}, f.title),
      h("p", { class: "muted" }, `Breaks ${f.invariant}. Found by ${f.engines.join(", ")} in ${plural(f.depth, "step")}.`),
    ),
    h("h3", {}, "How the system gets there"),
    strip(f),
    f.alternatives.length
      ? [
          h("h3", {}, "Fixing that step is not enough"),
          f.alternatives.map((a) =>
            h("div", { class: "alt" }, h("p", {}, "Even if ", h("code", {}, a.assumes_fixed), " is fixed, the same state is reachable:"), h("ol", {}, a.steps.map((s) => h("li", {}, s)))),
          ),
        ]
      : null,
    f.hints.length || f.recommendation
      ? [h("h3", {}, "How to fix it"), h("ul", { class: "fixes" }, f.hints.map((x) => h("li", {}, x)), f.recommendation ? h("li", {}, f.recommendation) : null)]
      : null,
    f.related.length ? h("p", { class: "muted small" }, `The same steps also break ${f.related.join(", ")}.`) : null,
    h(
      "details",
      {},
      h("summary", {}, "Risk calculation"),
      h("table", { class: "factors" }, h("tbody", {}, f.risk.factors.map((x) => h("tr", {}, h("td", {}, x.name), h("td", {}, fmt(x.value)), h("td", { class: "num" }, `× ${x.factor}`))))),
    ),
  );
}

function remediation(r: ScanReport): HTMLElement | null {
  const plan = r.remediation;
  if (!plan.rules.length) return null;
  return h(
    "section",
    { class: "plan" },
    h("h2", {}, "Smallest set of fixes"),
    h(
      "p",
      { class: "muted" },
      plan.status === "complete"
        ? `Rejecting these ${plural(plan.cut_transitions ?? plan.rules.length, "transition")} removes every attack path found, checked against the explored state graph.`
        : "These fixes remove most attack paths; some phantom states remain reachable through steps that cannot be blocked.",
    ),
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, h("th", {}, "Where"), h("th", {}, "Reject"), h("th", {}, "How"))),
      h(
        "tbody",
        {},
        plan.rules.map((x) =>
          h(
            "tr",
            {},
            h("td", {}, h("strong", {}, [x.service, x.endpoint].filter(Boolean).join(" / ") || x.rule), h("div", { class: "muted small" }, h("code", {}, x.rule))),
            h("td", { class: "small" }, x.instances.map((i) => h("div", {}, Object.entries(i.params).map(([k, v]) => `${k} ${v}`).join(", ") || "every call"))),
            h("td", {}, x.hint),
          ),
        ),
      ),
    ),
  );
}

function exportBar(r: ScanReport): HTMLElement {
  const scanId = state.scan?.id;
  const formats: [ReportFormat, string][] = [
    ["html", "HTML report"],
    ["sarif", "SARIF"],
    ["markdown", "Markdown"],
    ["json", "JSON"],
  ];
  return h(
    "div",
    { class: "toolbar" },
    formats.map(([fmtId, label]) =>
      h(
        "button",
        {
          onclick: async () => {
            const base = `phantom-${r.model.hash}`;
            if (fmtId === "json" || !scanId) {
              download(`${base}.json`, JSON.stringify(r, null, 2), "application/json");
              return;
            }
            download(`${base}.${fmtId === "markdown" ? "md" : fmtId}`, await client.report(scanId, fmtId));
          },
          disabled: fmtId !== "json" && !scanId,
        },
        `Save ${label}`,
      ),
    ),
    h("span", { class: "grow" }),
    ...openReportButton(),
  );
}

export function findingsView(): HTMLElement {
  const r = state.report;
  if (!r) return empty();
  const f = r.findings.find((x) => x.id === state.selected) ?? r.findings[0];
  const st = r.model.stats;
  const n = r.summary.findings;
  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head result" },
      h("p", { class: "muted" }, r.model.name),
      h("h1", { class: n ? "bad" : "good" }, n ? `${plural(n, "phantom state")} reachable` : "No phantom state is reachable"),
      h(
        "p",
        { class: "lede" },
        `Explored ${(st.explored_states ?? 0).toLocaleString()} states out of about 10`,
        h("sup", {}, String(st.state_space_log10)),
        ` possible ones, in ${plural(st.slices, "slice")}. ${r.summary.violated_invariants} of ${r.verdicts.length} invariants are broken and ${r.summary.proved_invariants} are proved. Took ${(r.duration_ms / 1000).toFixed(1)} s.`,
      ),
    ),
    exportBar(r),
    verdictTable(r),
    r.consistency.length ? h("div", { class: "panel error-panel" }, h("h3", {}, "The engines disagree"), h("ul", {}, r.consistency.map((c) => h("li", {}, c)))) : null,
    n
      ? h(
          "div",
          { class: "findings" },
          h(
            "nav",
            { class: "finding-list", "aria-label": "Phantom states" },
            r.findings.map((x) =>
              h(
                "button",
                { class: `finding ${x.id === f?.id ? "on" : ""}`, onclick: () => update({ selected: x.id }), "aria-pressed": x.id === f?.id ? "true" : "false" },
                h("span", { class: `score ${x.risk.label}` }, x.risk.score.toFixed(1)),
                h("span", { class: "t" }, x.title),
                h("span", { class: "m" }, `${x.id}, ${plural(x.depth, "step")}`),
              ),
            ),
          ),
          f ? detail(f) : null,
        )
      : null,
    remediation(r),
  );
}
