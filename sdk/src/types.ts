/**
 * Types shared by the SDK and the dashboard.
 *
 * Two families live here: the *input* model (what you write in YAML, or build
 * with {@link SecurityModel} / {@link CoreModelBuilder}) and the *output*
 * report produced by the engine (`phantom scan -f json` or the REST API).
 */

// ------------------------------------------------------------------ input: security layer

export type Scope = "global" | "tenant" | "user";
export type Sensitivity = "low" | "medium" | "high" | "critical";
export type Identity = "caller" | "service";

export interface RoleSpec {
  /** Permissions; suffix `@own` grants it only on resources the user owns. */
  permissions?: string[];
  inherits?: string[];
}

export interface UserSpec {
  roles: string[];
  tenant?: string;
}

export interface ResourceSpec {
  read: string;
  write?: string;
  tenant?: string;
  owner?: string;
  owners?: string[];
  sensitivity?: Sensitivity;
  shared?: boolean;
}

export interface ServiceSpec {
  /** Permissions of the service account. */
  permissions?: string[];
}

export interface StoreSpec {
  scope: Scope;
}

export interface AuthorizeSpec {
  /** A permission name, or `resource.read` / `resource.write`. */
  permission: string;
  /** `identity` (default for internal endpoints) uses whatever identity the request carries. */
  subject?: "caller" | "identity";
  /** `live` role assignment (default) or the roles copied into the session at sign-in. */
  source?: "live" | "session";
  /** Check ownership for `@own` permissions (default true). `false` models BOLA/IDOR. */
  object_level?: boolean;
}

export type EffectSpec =
  | "disclose"
  | "modify"
  | { forward: string | { to: string; identity?: Identity } }
  | { cache: string }
  | { serve: string }
  | { purge: string }
  | { grant_role: string };

export interface EndpointSpec {
  service: string;
  kind?: "entry" | "internal";
  route?: string;
  resource?: boolean;
  auth?: "session" | "none";
  authorize?: AuthorizeSpec | string | null;
  tenant_check?: boolean;
  effects?: EffectSpec[];
  description?: string;
}

export interface LifecycleSpec {
  logout?: boolean;
  revocation?: boolean;
  revocation_ends_sessions?: boolean;
}

export type CheckId =
  | "no_unauthorized_disclosure"
  | "no_cross_tenant_disclosure"
  | "no_unauthorized_modification"
  | "no_privilege_escalation"
  | "no_stale_authorization"
  | "no_confused_deputy";

export interface SecuritySpec {
  tenants?: string[];
  permissions?: string[];
  roles: Record<string, RoleSpec | string[]>;
  users: Record<string, UserSpec>;
  resources: Record<string, ResourceSpec>;
  services?: Record<string, ServiceSpec | string[]>;
  stores?: Record<string, StoreSpec | Scope>;
  endpoints?: Record<string, EndpointSpec>;
  lifecycle?: LifecycleSpec;
  checks?: CheckId[] | ["all"];
}

// ------------------------------------------------------------------ input: core language

export type Scalar = string | number | boolean;

export interface StoreDecl {
  /** `bool`, `int[lo..hi]` or a domain name. */
  type: string;
  index?: string[];
  default?: Scalar;
  description?: string;
}

export interface VariableDecl extends StoreDecl {
  init?: Record<string, Scalar> | string[];
  ghost?: boolean;
}

export interface ConstantDecl extends StoreDecl {
  values?: Record<string, Scalar> | string[];
}

export interface ActionDecl {
  params?: Record<string, string>;
  guard?: string | string[] | null;
  effect?: string | string[] | Record<string, Scalar>;
  legitimate?: string | string[] | null;
  description?: string;
  actor?: string;
  essential?: boolean;
  hint?: string;
  cost?: number;
  tags?: string[];
}

export interface InvariantDecl {
  always?: string;
  never?: string;
  severity?: "critical" | "high" | "medium" | "low" | "info";
  category?: string;
  title?: string;
  description?: string;
  recommendation?: string;
}

export interface ModelDocument {
  phantom?: 1;
  name: string;
  description?: string;
  domains?: Record<string, string[] | { values: string[]; labels?: Record<string, string> }>;
  constants?: Record<string, ConstantDecl | string>;
  variables?: Record<string, VariableDecl | string>;
  actions?: Record<string, ActionDecl>;
  invariants?: Record<string, InvariantDecl | string>;
  security?: SecuritySpec;
  meta?: Record<string, unknown>;
}

// ------------------------------------------------------------------ output: reports

export type RiskLabel = "critical" | "high" | "medium" | "low" | "info";
export type VerdictStatus = "violated" | "proved" | "bounded" | "unknown";
export type EngineName = "explicit" | "symbolic" | "fuzz";

export interface StateChange {
  var: string;
  from: unknown;
  to: unknown;
  ghost?: boolean;
}

export interface TraceStep {
  step: number;
  action: string;
  rule: string;
  params: Record<string, string>;
  actor: string | null;
  description: string;
  changes: StateChange[];
  state_key: string;
  chokepoint: boolean;
}

export interface Risk {
  score: number;
  label: RiskLabel;
  factors: { name: string; value: unknown; factor: number }[];
}

export interface Finding {
  id: string;
  invariant: string;
  obligation: string;
  title: string;
  description: string;
  severity: string;
  category: string;
  binding: Record<string, string>;
  binding_ids: Record<string, string>;
  engines: EngineName[];
  depth: number;
  trace: TraceStep[];
  final_state: Record<string, unknown>;
  conditions: { var: string; value: unknown; ghost?: boolean }[];
  chokepoints: number[];
  alternatives: { assumes_fixed: string; steps: string[] }[];
  recommendation: string;
  hints: string[];
  related: string[];
  risk: Risk;
}

export interface Verdict {
  invariant: string;
  status: VerdictStatus;
  severity: string;
  category: string;
  description: string;
  expression: string;
  kind: "always" | "never";
  obligations: { total: number; violated: number; proved: number; bounded: number; unknown: number };
  methods: Record<string, number>;
}

export interface RemediationRule {
  rule: string;
  hint: string;
  instances: { label: string; params: Record<string, string>; legitimate: boolean }[];
  breaks_intended_use: boolean;
  paths: number;
  kind: string;
  endpoint: string | null;
  service: string | null;
}

export interface Remediation {
  status: "complete" | "partial" | "nothing-to-fix" | "needs-explicit-engine";
  rules: RemediationRule[];
  cut_transitions?: number;
  iterations: number;
  paths_considered?: number;
  unfixable: string[];
}

export interface GraphNode {
  id: string;
  label: string;
  kind: "initial" | "state" | "phantom";
  depth: number;
  chokepoint?: boolean;
  findings?: string[];
}

export interface GraphEdge {
  source: string;
  target: string;
  label: string;
  rule: string;
  findings: string[];
}

export interface ModelStats {
  domains: number;
  variables: number;
  slots: number;
  rules: number;
  ground_actions: number;
  invariants: number;
  obligations: number;
  state_space_log10: number;
  slices: number;
  largest_slice_slots: number;
  explored_states: number | null;
  security?: Record<string, number>;
}

export interface ScanReport {
  tool: { name: string; version: string };
  model: {
    name: string;
    description: string;
    hash: string;
    stats: ModelStats;
    rules: {
      name: string;
      params: { name: string; domain: string }[];
      guard: string;
      effect: string;
      description: string;
      essential: boolean;
      hint: string;
      meta: Record<string, unknown>;
    }[];
    locations?: { invariants: Record<string, number | null>; rules: Record<string, number | null> };
  };
  options: ScanOptions;
  engines: {
    explicit?: { slices: number; states: number; transitions: number; complete_slices: number; max_depth: number; time_ms: number };
    symbolic?: { violated: number; proved: number; bounded: number; unknown: number; bmc_depth: number; time_ms: number };
    fuzz?: { sequences: number; violations: number; max_steps: number; time_ms: number };
  };
  summary: {
    findings: number;
    by_risk: Record<RiskLabel, number>;
    violated_invariants: number;
    proved_invariants: number;
    max_risk: number;
  };
  verdicts: Verdict[];
  findings: Finding[];
  remediation: Remediation;
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  consistency: string[];
  duration_ms: number;
}

export interface ScanOptions {
  engines?: EngineName[];
  max_states?: number;
  max_depth?: number | null;
  bmc_depth?: number;
  induction_depth?: number;
  fuzz_examples?: number;
  fuzz_steps?: number;
  slicing?: boolean;
  seed?: number;
  time_budget?: number;
}

export interface ModelSummary {
  name: string;
  description: string;
  domains: Record<string, string[]>;
  constants: number;
  variables: { name: string; type: string; index: string[]; slots: number; ghost: boolean }[];
  rules: { name: string; ground_actions: number }[];
  invariants: { name: string; kind: string; severity: string; obligations: number; trivial: number }[];
  slots: number;
  ground_actions: number;
  obligations: number;
  state_space_log10: number;
  slices: number;
  largest_slice_slots: number;
  security: Record<string, number> | null;
  warnings: string[];
}

export interface ModelRecord {
  id: string;
  name: string;
  sha256: string;
  summary: ModelSummary;
  created_at: string;
  source?: string;
}

export interface ScanRecord {
  id: string;
  model_id: string;
  model_name: string | null;
  status: "queued" | "running" | "completed" | "failed";
  options: ScanOptions;
  summary: ScanReport["summary"] | null;
  error: string | null;
  progress: { stage: string; fraction: number } | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  report?: ScanReport | null;
}

export interface Example {
  id: string;
  file: string;
  name: string;
  description: string;
  source: string;
}

export interface MonitorEvent {
  ts?: string;
  action: string;
  params?: Record<string, string>;
}

export interface MonitorResult {
  model: string;
  events: number;
  applied: number;
  phantom: boolean;
  violations: { event: number; ts?: string; invariant: string; obligation: string; severity: string; title: string }[];
  divergences: { event: number; ts?: string; action: string; reason: string }[];
  unknown: { event: number; ts?: string; action: string; params: unknown; reason: string }[];
  timeline: {
    event: number;
    ts?: string;
    action: string;
    description: string;
    allowed_by_model: boolean;
    changes: StateChange[];
    violations: string[];
  }[];
}

export interface DiffResult {
  old: string;
  new: string;
  introduced: { obligation: string; title: string; invariant: string; risk: number; depth: number }[];
  fixed: { obligation: string; title: string; invariant: string; risk: number; depth: number }[];
  persisting: { obligation: string; title: string; invariant: string; risk: number; depth: number }[];
  verdict_changes: { invariant: string; before: string | null; after: string | null }[];
  regression: boolean;
}

export interface ModelErrorDetail {
  message: string;
  path?: string | null;
  line?: number | null;
  col?: number | null;
  hint?: string | null;
}
