export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface Indicator {
  code: string;
  source: "rule" | "url" | "normalization" | "threat_intel" | "model";
  severity: "info" | "low" | "medium" | "high" | "critical";
  weight: number;
  title: string;
  evidence: string;
  span: [number, number] | null;
  attack_techniques: string[];
}

export interface UrlFinding { code: string; severity: string; weight: number; detail: string; evidence: string }

export interface UrlResult {
  input: string;
  normalized: string | null;
  host: string | null;
  host_unicode: string | null;
  registrable_domain: string | null;
  score: number;
  official_brand: string | null;
  impersonated_brand: string | null;
  findings: UrlFinding[];
  threat_intel_matches: { source: string; indicator: string; kind: string; first_seen: string | null }[];
}

export interface Assessment {
  scan_id: string | null;
  receipt: string | null;
  kind: "message" | "url";
  category: string;
  risk_level: RiskLevel;
  risk_score: number;
  model_confidence: number | null;
  category_scores: Record<string, number>;
  components: Record<string, number>;
  language: { detected: string; distribution: Record<string, number>; evidence_share: number; is_mixed: boolean } | null;
  indicators: Indicator[];
  urls: UrlResult[];
  recommendations: { code: string; text: string }[];
  limitations: { code: string; text: string }[];
  model_version: string | null;
  analysed_text: string | null;
  thresholds: { medium: number; high: number; critical: number };
  model_weight?: number | null;
  created_at: string;
}

export interface Problem { title: string; status: number; detail?: string; request_id?: string }

export interface FoldMetric { mean: number; std: number }
export interface ReliabilityBin {
  lower: number;
  upper: number;
  n: number;
  mean_predicted: number | null;
  observed_malicious: number | null;
}

export interface SystemResult {
  macro_f1: FoldMetric;
  binary_precision: FoldMetric;
  binary_recall: FoldMetric;
  binary_f1: FoldMetric;
  false_positive_rate: FoldMetric;
  pr_auc?: FoldMetric;
  brier_binary?: FoldMetric;
  ece_top_label?: FoldMetric;
  per_language_binary_f1: Record<string, number>;
  confusion_matrix?: { labels: string[]; matrix: number[][] };
  reliability_binary?: ReliabilityBin[];
  per_class_pooled?: Record<string, { precision: number; recall: number; f1: number; support: number }>;
}
export interface ModelInfo {
  name: string;
  version: string;
  sha256: string;
  system: string | null;
  fusion: { model_weight: number; medium: number; high: number; critical: number } | null;
  data: { examples: number; campaigns: number; kind: string; sha256: string; label_counts: Record<string, number>; language_counts: Record<string, number> };
  evaluation: {
    protocol: string;
    warning: string;
    results: Record<string, SystemResult>;
    fused_risk?: Record<"medium_or_above" | "high_or_above", FusedLevel>;
    sealed?: SealedEvaluation;
  };
}

/** One score per metric: the sealed set is scored once, not over folds. */
export interface SealedResult {
  macro_f1: number;
  binary_precision: number;
  binary_recall: number;
  false_positive_rate: number;
  pr_auc?: number;
}

/** Caught and false-alarm counts on the sealed set, for all languages and each one. */
export interface SealedCounts {
  malicious: number;
  benign: number;
  caught: number;
  missed: number;
  false_alarms: number;
  correctly_passed: number;
  recall: number | null;
  false_alarm_rate: number | null;
}

export interface SealedEvaluation {
  templates: number;
  examples: number;
  results: Record<string, SealedResult>;
  fused_risk: Record<"medium_or_above" | "high_or_above", FusedLevel>;
  counts?: Record<"rules_only" | "model_only" | "hybrid_classifier" | "fused_medium_or_above", Record<string, SealedCounts>>;
}

export interface Rates {
  recall: number | null;
  false_alarm_rate: number | null;
  malicious: number;
  benign: number;
}

export interface FusedLevel {
  overall: Rates;
  per_language: Record<string, Rates>;
}
