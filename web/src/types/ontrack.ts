export type LayerStatus =
  | "PASS"
  | "FAIL"
  | "PARTIAL"
  | "NOT_TESTED"
  | "NOT_APPLICABLE"
  | "INCONCLUSIVE";

export type ReadinessVerdict =
  | "READY"
  | "CONDITIONAL"
  | "NEEDS_VERIFICATION"
  | "BLOCKED";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "member" | "viewer";
  is_active: boolean;
  created_at: string;
}

export interface TokenBundle {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: User;
}

export interface AuthProviders {
  google_oauth_enabled: boolean;
  google_client_id: string;
  github_oauth_enabled: boolean;
  smtp_enabled: boolean;
  dev_reset_mode: boolean;
}

export interface ForgotPasswordResult {
  status: string;
  message: string;
  delivery: string;
  dev_reset_token?: string | null;
  expires_in_minutes: number;
}

export interface GitHubStatus {
  connected: boolean;
  username: string;
  email: string;
  avatar_url: string;
  scopes: string;
  oauth_configured: boolean;
}

export interface GitHubRepo {
  id: number;
  full_name: string;
  name: string;
  owner: string;
  description: string;
  private: boolean;
  default_branch: string;
  clone_url: string;
  html_url: string;
  language: string;
  stargazers_count: number;
  updated_at: string;
}

export interface ExtensionCatalogItem {
  id: string;
  name: string;
  category: "ide" | "agent" | "llm";
  badge: string;
  supported_clients: string[];
  description: string;
  download_url: string | null;
  download_label: string;
  github_url: string;
  install_command: string;
  config_snippet: string;
  steps: string[];
}

export interface Project {
  id: string;
  owner_id: string;
  name: string;
  source_type: "local" | "git" | "zip";
  source_uri: string;
  description: string;
  default_branch: string;
  created_at: string;
  updated_at: string;
  scan_count: number;
  latest_scan_id: string | null;
  latest_verdict: ReadinessVerdict | null;
}

export interface LayerResult {
  layer: string;
  display_name: string;
  agent: string;
  status: LayerStatus;
  status_reason: string;
  verified_modes: string[];
  unverified_modes: string[];
  checks_executed: number;
  finding_count: number;
}

export interface Finding {
  finding_id: string;
  rule_id: string;
  layer: string;
  severity: Severity;
  title: string;
  description: string;
  recommendation: string;
  evidence_ids: string[];
  locations: Array<{
    file_path?: string | null;
    line_start?: number | null;
    endpoint?: string | null;
  }>;
  reproduction_steps: string[];
}

export interface EvidenceRecord {
  evidence_id: string;
  layer: string;
  tool_name: string;
  check_id: string;
  verification_mode: string;
  sha256_digest: string;
  summary: string;
  raw_output: string;
  structured_data: Record<string, unknown>;
  collected_at: string;
}

export interface AIInterpretation {
  agent: string;
  layer: string | null;
  model_name: string;
  confidence: number;
  summary: string;
  cited_evidence_ids: string[];
  caveats: string[];
  generated_at: string;
}

export interface ScanSummary {
  id: string;
  project_id: string;
  mode: "standard" | "multi_agent";
  status: "queued" | "running" | "completed" | "failed";
  verdict: ReadinessVerdict | null;
  verdict_rationale: string;
  findings_total: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  hallucination_passed: boolean | null;
  grounding_rate_pct: number | null;
  error_message: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface ScanDetail extends ScanSummary {
  options: Record<string, unknown>;
  summary: Record<string, unknown>;
  layers: LayerResult[];
  findings: Finding[];
  evidence_count: number;
  ai_interpretation_count: number;
  has_markdown_artifact: boolean;
  has_json_artifact: boolean;
  has_txt_artifact?: boolean;
}

export interface GeneratedPatch {
  patch_id: string;
  finding_id: string;
  rule_id: string;
  layer: string;
  severity: Severity;
  title: string;
  summary: string;
  edits: Array<{
    file_path: string;
    before_sha256: string;
    after_sha256: string;
    unified_diff: string;
  }>;
}

export interface RemediationSession {
  id: string;
  project_id: string;
  dry_run: boolean;
  findings_before: number;
  findings_after: number;
  net_findings_resolved: number;
  patches_proposed: number;
  patches_approved: number;
  patches_verified_fixed: number;
  patches_rolled_back: number;
  patch_success_rate_pct: number;
  created_at: string;
  report: {
    patches?: GeneratedPatch[];
    outcomes?: Array<{
      patch_id: string;
      rule_id: string;
      status: string;
      detail: string;
      rolled_back: boolean;
      finding_resolved: boolean;
    }>;
  };
}
