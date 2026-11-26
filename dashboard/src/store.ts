import { PhantomClient, type Example, type ModelSummary, type ModelErrorDetail, type ScanOptions, type ScanReport, type ScanRecord } from "@phantom-state/sdk";

export type View = "model" | "scan" | "findings" | "graph" | "history";

export interface State {
  view: View;
  online: boolean | null;
  version: string;
  examples: Example[];
  exampleId: string;
  source: string;
  summary: ModelSummary | null;
  modelError: ModelErrorDetail | null;
  options: Required<Pick<ScanOptions, "engines" | "max_states" | "bmc_depth" | "fuzz_examples" | "time_budget" | "slicing">>;
  scan: ScanRecord | null;
  running: boolean;
  runError: string | null;
  report: ScanReport | null;
  selected: string | null;
  history: ScanRecord[];
}

const listeners = new Set<() => void>();

export const client = new PhantomClient({
  baseUrl: (import.meta.env.VITE_PHANTOM_API as string | undefined) ?? "",
  apiKey: (import.meta.env.VITE_PHANTOM_API_KEY as string | undefined) || undefined,
});

export const state: State = {
  view: "model",
  online: null,
  version: "",
  examples: [],
  exampleId: "",
  source: "",
  summary: null,
  modelError: null,
  options: { engines: ["explicit", "symbolic", "fuzz"], max_states: 200_000, bmc_depth: 12, fuzz_examples: 300, time_budget: 120, slicing: true },
  scan: null,
  running: false,
  runError: null,
  report: null,
  selected: null,
  history: [],
};

export function update(patch: Partial<State>): void {
  Object.assign(state, patch);
  for (const fn of listeners) fn();
}

export function subscribe(fn: () => void): void {
  listeners.add(fn);
}

export function go(view: View): void {
  if (location.hash !== `#${view}`) location.hash = view;
  update({ view });
}
