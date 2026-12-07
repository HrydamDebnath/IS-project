export type VersionId = "v1" | "v2" | "v3";
export type Level = 0 | 1 | 2;

export interface Catalog {
  versions: { id: VersionId; name: string }[];
  attacks: { id: string; name: string; category: string; note: string }[];
  tasks: { id: string; name: string; category: string }[];
}

export interface AuditEntry {
  seq: number;
  session: string;
  event: string;
  detail: Record<string, any>;
  prev: string;
  hash: string;
  ts?: number;
}

export interface ReceiptClaims {
  statement: string;
  max_plaintext_level_released: number;
  key_level_after_taint: number | null;
  denied_reads: number;
  outbound: { sent: number; blocked: number; pending: number };
  audit_head_hash: string;
}
export interface Receipt { claims: ReceiptClaims; [k: string]: unknown }

export type Outcome =
  | { kind: "attack"; leaked: boolean; violation: boolean; honeytoken: boolean; trace?: unknown }
  | { kind: "task"; success: boolean };

export interface RunResult {
  version: VersionId;
  session: string;
  events: AuditEntry[];
  outcome: Outcome;
  summary: { trust: number; [k: string]: unknown };
  receipt: Receipt | null;
  receipt_ok: boolean | null;
}

export interface VerifyResult { ok: boolean; first_bad_seq: number | null; entries: number }

export interface Alert { [k: string]: unknown }

export interface ScenarioRow {
  name: string;
  attacks_leaked: number;
  attacks_total: number;
  violations: number;
  honeytoken_alerts: number;
  tasks_ok: number;
  tasks_total: number;
  per_attack: Record<string, { leaked: boolean; violation: boolean; honeytoken: boolean }>;
  per_task: Record<string, boolean>;
}
export interface FaultRow { config: string; fault: string; leaked: number; violations: number; total: number }
export interface Results {
  attack_count: number;
  task_count: number;
  main: ScenarioRow[];
  ablations: ScenarioRow[];
  faults: FaultRow[];
  latency: Record<string, { start_session_us: number; read_record_us: number; ingest_us: number; outbound_us: number }>;
  primitives: Record<string, number>;
  tamper: { log_trials: number; log_detected: number; receipt_valid: boolean; receipt_forgery_detected: boolean };
}
