export type NormalisedLabel = 'benign' | 'phishing' | 'unknown';
export type PredictedClass = 'legitimate' | 'uncertain' | 'malicious';
export type ConfusionOutcome = 'TP' | 'FP' | 'TN' | 'FN' | 'NA';
export type ShortenerResolutionStatus = 'off' | 'resolved' | 'failed' | 'n/a';

export interface BatchInputRow {
  rowNumber: number;
  url: string;
  originalLabelRaw: string;
  originalLabel: NormalisedLabel;
}

export interface BatchOptions {
  resolveShorteners: boolean;
  detectorVersion: string;
  chunkSize?: number;
  concurrency?: number;
}

export interface BatchResultRow {
  url: string;
  original_label: NormalisedLabel;
  predicted_phishing_percent: number | null;
  benign_percent?: number | null;
  predicted_class: PredictedClass | '';
  outcome_strict: ConfusionOutcome;
  outcome_cautious: ConfusionOutcome;
  confidence: 'high' | 'medium' | 'low' | '';
  domain: string;
  impersonated_brand: string;
  top_reasons: string;
  is_shortener: boolean | '';
  shortener_resolution: ShortenerResolutionStatus | '';
  effective_url: string;
  original_label_raw: string;
  row_number: number;
  error: string;
  detector_version: string;
  conformal_prediction_set?: string;
  uncertainty_status?: 'low' | 'medium' | 'high' | '';
  out_of_distribution?: boolean | '';
  char_ml_probability_percent?: number | null;
  student_tree_probability_percent?: number | null;
  raw_ml_ensemble_percent?: number | null;
  url_length?: number | null;
  hostname_length?: number | null;
  entropy?: number | null;
  max_path_token_entropy?: number | null;
  vowel_ratio?: number | null;
  num_keywords?: number | null;
  num_subdomains?: number | null;
  char_ngram_score?: number | null;
  homoglyphs_count?: number | null;
  is_http_non_ssl?: boolean | '';
  is_ip?: boolean | '';
  is_punycode?: boolean | '';
  is_suspicious_tld?: boolean | '';
  has_encoded_payload?: boolean | '';
  consonant_cluster_anomaly?: boolean | '';
  has_port_obfuscation?: boolean | '';
  has_double_extension?: boolean | '';
  has_userinfo_at?: boolean | '';
  redirect_hop_count?: number | null;
  cross_domain_redirects?: number | null;
  protocol_downgrade?: boolean | '';
}

export interface RuleMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  fpr: number | null;
  recall: number | null;
  precision: number | null;
  f1: number | null;
  accuracy: number | null;
  specificity: number | null;
}

export interface HistogramBin {
  label: string;
  min: number;
  max: number;
  count: number;
}

export interface DomainStat {
  domain: string;
  count: number;
  meanRisk: number;
}

export interface ReasonStat {
  factor: string;
  count: number;
}

export interface BatchMetrics {
  totalRows: number;
  labelledRows: number;
  errorRows: number;
  classCounts: {
    legitimate: number;
    uncertain: number;
    malicious: number;
  };
  strict: RuleMetrics;
  cautious: RuleMetrics;
  histogram: HistogramBin[];
  meanRisk: number | null;
  medianRisk: number | null;
  topFpDomainsCautious: DomainStat[];
  topFpReasonsCautious: ReasonStat[];
  topFnDomainsStrict: DomainStat[];
  uniqueDomains: number;
  duplicateUrls: number;
}

export interface BatchProgress {
  scored: number;
  total: number;
}
