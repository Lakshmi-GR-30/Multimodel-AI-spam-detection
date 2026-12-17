export type RiskTier = "Low Risk" | "Suspicious" | "High Risk";
export type UrlVerdict = "safe" | "suspicious" | "malicious";
export type InputTab = "text" | "audio" | "url";

export interface HighlightedPhraseReason {
  phrase: string;
  reason: string;
}

export interface TranscriptSegment {
  start: number;
  end: number;
  text: string;
}

export interface AudioMetadataSummary {
  raw_transcript: string;
  normalized_transcript: string;
  language: string;
  language_probability: number;
  duration_seconds: number;
  segments: TranscriptSegment[];
}

export interface ExtractedEntities {
  urls: string[];
  phone_numbers: string[];
  crypto_wallets: string[];
  payment_handles: string[];
  organizations: string[];
  amounts: string[];
}

export interface UrlAnalysisItem {
  original_url: string;
  final_url: string;
  redirect_chain: string[];
  domain_age_days: number | null;
  is_shortened: boolean;
  typosquat_target: string | null;
  risk_score: number;
  verdict: UrlVerdict;
  flags: string[];
  risk_tier?: RiskTier;
  registrar?: string | null;
  country?: string | null;
  ssl_valid?: boolean | null;
  ssl_issuer?: string | null;
  ssrf_blocked?: boolean;
  override_applied?: boolean;
  override_reason?: string | null;
}

export interface SemanticScamAssessment {
  scam_probability: number;
  nlp_risk_score: number;
  scam_category: string;
  tactics_detected: string[];
  highlighted_phrases: HighlightedPhraseReason[];
  plain_language_explanation: string;
  is_likely_legitimate_alert: boolean;
}

export interface ScoreBreakdown {
  nlp_risk_score: number;
  max_url_risk_score: number;
  entity_bonus: number;
  formula_used: string;
}

export interface UnifiedRiskReport {
  scan_id: string;
  input_type: string;
  overall_score: number;
  risk_tier: RiskTier;
  scam_category: string;
  is_likely_legitimate_alert: boolean;
  override_applied: boolean;
  override_reason: string | null;
  analyzed_text: string;
  audio_metadata: AudioMetadataSummary | null;
  extracted_entities: ExtractedEntities;
  url_results: UrlAnalysisItem[];
  nlp_assessment: SemanticScamAssessment | null;
  highlighted_phrases: HighlightedPhraseReason[];
  red_flags: string[];
  recommended_actions: string[];
  plain_language_explanation: string;
  score_breakdown: ScoreBreakdown;
  created_at: string;
}

export interface ScanHistoryRecord {
  scan_id: string;
  input_type: string;
  overall_score: number;
  risk_tier: string;
  scam_category: string;
  created_at: string;
}
