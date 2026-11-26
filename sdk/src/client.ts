/** Typed client for the PHANTOM STATE REST API. Works in browsers and Node 18+. */

import type {
  DiffResult,
  Example,
  ModelErrorDetail,
  ModelRecord,
  ModelSummary,
  MonitorEvent,
  MonitorResult,
  ScanOptions,
  ScanRecord,
} from "./types.js";

export type ReportFormat = "json" | "sarif" | "html" | "markdown" | "dot" | "mermaid";

export interface ClientOptions {
  /** Base URL of the API, e.g. `http://localhost:8000`. Empty means same origin. */
  baseUrl?: string;
  /** Sent as `X-API-Key` when the server is configured with `PHANTOM_API_KEY`. */
  apiKey?: string;
  fetch?: typeof fetch;
}

export class PhantomApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly detail?: ModelErrorDetail | unknown,
  ) {
    super(message);
    this.name = "PhantomApiError";
  }
}

export class PhantomClient {
  private readonly base: string;
  private readonly key?: string;
  private readonly fetcher: typeof fetch;

  constructor(options: ClientOptions = {}) {
    this.base = (options.baseUrl ?? "").replace(/\/+$/, "");
    this.key = options.apiKey;
    this.fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private async request<T>(method: string, path: string, body?: unknown, raw = false): Promise<T> {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.key) headers["X-API-Key"] = this.key;
    const res = await this.fetcher(`${this.base}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!res.ok) {
      let detail: unknown;
      let message = `${res.status} ${res.statusText}`;
      try {
        const data = (await res.json()) as { error?: ModelErrorDetail; detail?: unknown };
        detail = data.error ?? data.detail;
        if (data.error?.message) message = data.error.message;
        else if (typeof data.detail === "string") message = data.detail;
        else if (Array.isArray(data.detail)) message = data.detail.map((d: { msg?: string }) => d.msg).join("; ");
      } catch {
        /* not JSON */
      }
      throw new PhantomApiError(res.status, message, detail);
    }
    if (res.status === 204) return undefined as T;
    return (raw ? await res.text() : await res.json()) as T;
  }

  health(): Promise<{ status: string; version: string; database: string }> {
    return this.request("GET", "/api/health");
  }

  examples(): Promise<Example[]> {
    return this.request("GET", "/api/examples");
  }

  validate(source: string): Promise<{ ok: true; summary: ModelSummary }> {
    return this.request("POST", "/api/validate", { source });
  }

  expand(source: string): Promise<{ ok: true; ir: Record<string, unknown> }> {
    return this.request("POST", "/api/expand", { source });
  }

  createModel(source: string, name?: string): Promise<ModelRecord> {
    return this.request("POST", "/api/models", { source, name });
  }

  listModels(): Promise<ModelRecord[]> {
    return this.request("GET", "/api/models");
  }

  getModel(id: string): Promise<ModelRecord> {
    return this.request("GET", `/api/models/${encodeURIComponent(id)}`);
  }

  deleteModel(id: string): Promise<void> {
    return this.request("DELETE", `/api/models/${encodeURIComponent(id)}`);
  }

  /** Start a scan. With `wait: true` the server runs it synchronously and returns the report. */
  scan(input: { source: string } | { modelId: string }, options: ScanOptions = {}, wait = false): Promise<ScanRecord> {
    const body = "source" in input ? { source: input.source, options } : { model_id: input.modelId, options };
    return this.request("POST", `/api/scans${wait ? "?wait=true" : ""}`, body);
  }

  getScan(id: string): Promise<ScanRecord> {
    return this.request("GET", `/api/scans/${encodeURIComponent(id)}`);
  }

  listScans(): Promise<ScanRecord[]> {
    return this.request("GET", "/api/scans");
  }

  deleteScan(id: string): Promise<void> {
    return this.request("DELETE", `/api/scans/${encodeURIComponent(id)}`);
  }

  /** Poll a scan until it completes or fails. */
  async waitForScan(
    id: string,
    { intervalMs = 400, timeoutMs = 10 * 60_000, onProgress }: { intervalMs?: number; timeoutMs?: number; onProgress?: (s: ScanRecord) => void } = {},
  ): Promise<ScanRecord> {
    const end = Date.now() + timeoutMs;
    for (;;) {
      const s = await this.getScan(id);
      onProgress?.(s);
      if (s.status === "completed" || s.status === "failed") return s;
      if (Date.now() > end) throw new PhantomApiError(408, "timed out waiting for the scan");
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }

  reportUrl(id: string, format: ReportFormat): string {
    return `${this.base}/api/scans/${encodeURIComponent(id)}/report.${format}`;
  }

  report(id: string, format: ReportFormat): Promise<string> {
    return this.request("GET", `/api/scans/${encodeURIComponent(id)}/report.${format}`, undefined, true);
  }

  monitor(source: string, input: { events: MonitorEvent[] } | { log: string }, strict = false): Promise<MonitorResult> {
    return this.request("POST", "/api/monitor", { source, ...input, strict });
  }

  diff(oldSource: string, newSource: string, options: ScanOptions = { engines: ["explicit"] }): Promise<DiffResult> {
    return this.request("POST", "/api/diff", { old_source: oldSource, new_source: newSource, options });
  }
}
