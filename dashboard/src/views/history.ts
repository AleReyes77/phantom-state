import { h, icon } from "../dom";
import { client, go, state, update } from "../store";

export async function refreshHistory(): Promise<void> {
  try {
    update({ history: await client.listScans() });
  } catch {
    update({ history: [] });
  }
}

async function open(id: string): Promise<void> {
  const s = await client.getScan(id);
  if (s.report) {
    update({ scan: s, report: s.report, selected: s.report.findings[0]?.id ?? null });
    go("findings");
  }
}

export function historyView(): HTMLElement {
  const rows = state.history;
  return h(
    "section",
    { class: "view" },
    h(
      "header",
      { class: "view-head" },
      h("h1", {}, "Past scans"),
      h("p", { class: "lede" }, "Scans are stored by the engine (PostgreSQL in Docker, SQLite when run locally)."),
    ),
    h("div", { class: "toolbar" }, h("button", { onclick: () => void refreshHistory(), disabled: !state.online }, icon("refresh", 16), "Refresh")),
    rows.length
      ? h(
          "div",
          { class: "panel table-panel" },
          h(
            "table",
            { class: "history" },
            h("thead", {}, h("tr", {}, h("th", {}, "Model"), h("th", {}, "Status"), h("th", { class: "num" }, "Phantom states"), h("th", { class: "num" }, "Highest risk"), h("th", {}, "Started"), h("th", {}))),
            h(
              "tbody",
              {},
              rows.map((s) =>
                h(
                  "tr",
                  {},
                  h("td", {}, s.model_name ?? s.model_id),
                  h("td", {}, h("span", { class: `status ${s.status}` }, s.status)),
                  h("td", { class: "num" }, s.summary ? String(s.summary.findings) : "—"),
                  h("td", { class: "num" }, s.summary ? s.summary.max_risk.toFixed(1) : "—"),
                  h("td", {}, s.created_at ? new Date(s.created_at).toLocaleString() : "—"),
                  h("td", { class: "num" }, s.status === "completed" ? h("button", { class: "small-button", onclick: () => void open(s.id) }, "Open") : s.error ? h("span", { class: "muted small" }, s.error) : null),
                ),
              ),
            ),
          ),
        )
      : h("div", { class: "panel quiet" }, h("p", { class: "muted" }, state.online ? "No scans yet. Run one and it will appear here." : "The engine is offline, so the history is unavailable.")),
  );
}
