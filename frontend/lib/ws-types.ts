import type { Indicator, RiskLevel } from "./types";

export interface NumberedPage<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface WorkspaceScan {
  id: string;
  kind: "message" | "url";
  category: string;
  risk_level: RiskLevel;
  risk_score: number;
  language: string;
  indicator_codes: string[];
  registrable_domains: string[];
  created_at: string;
  is_demo: boolean;
  kept: boolean;
  case_ids: string[];
}

export interface Technique {
  id: string;
  name: string;
  url: string;
}

export interface Evidence {
  code: string;
  source: string;
  severity: string;
  weight: number;
  title: string;
  techniques: Technique[];
}

export interface ScanDetail {
  scan: WorkspaceScan;
  expires_at: string;
  rules: Evidence[];
  link_findings: Evidence[];
  obfuscation: Evidence[];
  model_signals: Evidence[];
  other: Evidence[];
  components: Record<string, number>;
  model_weight: number | null;
  model_version: string | null;
  techniques: Technique[];
  feedback: string | null;
  kept_until: string | null;
  timeline: { at: string; kind: string; detail: Record<string, unknown> }[];
}

export interface Count {
  key: string;
  count: number;
  /** Localised name of a rule or link finding; null for other counts. */
  label?: string | null;
}

export interface Overview {
  window_days: number;
  total_scans: number;
  scans_per_day: ({ date: string } & Record<RiskLevel, number>)[];
  risk_levels: Count[];
  languages: Count[];
  top_rules: Count[];
  top_link_findings: Count[];
  open_cases: Count[];
  model_version: string | null;
  model_trained: string | null;
  demo_scans: number;
}

export interface WorkspaceStatus {
  demo_scans: number;
  demo_cases: number;
  storage_enabled: boolean;
}

export interface IndicatorRow {
  kind: "domain" | "url" | "ip";
  value: string;
  origin: "scans" | "threat_intel";
  first_seen: string;
  last_seen: string;
  count: number;
  max_risk: RiskLevel | null;
  findings: string[];
  sources: string[];
}

export interface Campaign {
  key: string;
  basis: "shared_domain" | "same_rules";
  scans: number;
  first_seen: string;
  last_seen: string;
  risk_levels: Record<string, number>;
  languages: Record<string, number>;
  scan_ids: string[];
}

export interface SearchHit {
  kind: "scan" | "case" | "domain" | "user";
  id: string;
  label: string;
}

export const CASE_STATUSES = ["new", "triaging", "confirmed_fraud", "false_positive", "closed"] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];

export interface CaseSummary {
  id: string;
  title: string;
  status: CaseStatus;
  severity: RiskLevel;
  assignee: string | null;
  scan_count: number;
  created_at: string;
  updated_at: string;
  is_demo: boolean;
}

export interface CaseEvent {
  id: number;
  kind: string;
  actor: string | null;
  body: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface CaseDetail extends CaseSummary {
  scans: WorkspaceScan[];
  events: CaseEvent[];
}

export interface KeptMessage {
  scan_id: string;
  text: string;
  analysed_text: string;
  kept_until: string;
  indicators: Indicator[];
}

export interface AuditEntry {
  id: number;
  action: string;
  actor: string | null;
  target: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface Health {
  database: string;
  redis: string;
  model: Record<string, unknown>;
  migration: string | null;
  storage: { enabled: boolean; next_expiry: string | null };
  retention: { scan_days: number; content_days: number; audit_days: number };
  rows: Record<string, number>;
}

export interface ApiKeyRow {
  id: string;
  prefix: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface UserRow {
  id: string;
  email: string;
  role: "admin" | "analyst" | "member";
  is_active: boolean;
  created_at: string;
  active_keys: number;
}

export interface AttackMap {
  attack_version: string;
  techniques: Technique[];
  rules: Record<string, string[]>;
  link_findings: Record<string, string[]>;
}
