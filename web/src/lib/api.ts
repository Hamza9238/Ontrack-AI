import type {
  AIInterpretation,
  AuthProviders,
  EvidenceRecord,
  ExtensionCatalogItem,
  ForgotPasswordResult,
  GitHubRepo,
  GitHubStatus,
  Project,
  RemediationSession,
  ScanDetail,
  ScanSummary,
  TokenBundle,
  User,
} from "@/types/ontrack";

export const API_BASE =
  process.env.NEXT_PUBLIC_ONTRACK_API_URL || "http://127.0.0.1:8000";

const TOKEN_KEY = "ontrack_access_token";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (typeof window === "undefined") return;
  if (token) {
    window.localStorage.setItem(TOKEN_KEY, token);
  } else {
    window.localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) message = body.detail;
    } catch {
      // keep statusText fallback
    }
    throw new Error(message);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

async function requestText(path: string, init: RequestInit = {}): Promise<string> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) message = body.detail;
    } catch {
      // keep statusText fallback
    }
    throw new Error(message);
  }
  return res.text();
}

export const ontrackApi = {
  register(payload: { email: string; password: string; full_name: string }) {
    return request<TokenBundle>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  login(payload: { email: string; password: string }) {
    return request<TokenBundle>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  logout() {
    return request<{ status: string }>("/api/v1/auth/logout", { method: "POST" });
  },
  me() {
    return request<User>("/api/v1/auth/me");
  },
  authProviders() {
    return request<AuthProviders>("/api/v1/auth/providers");
  },
  forgotPassword(email: string) {
    return request<ForgotPasswordResult>("/api/v1/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
  },
  resetPassword(token: string, newPassword: string) {
    return request<{ status: string }>("/api/v1/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, new_password: newPassword }),
    });
  },
  exchangeOAuthCode(code: string) {
    return request<TokenBundle>("/api/v1/auth/oauth/exchange", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },
  githubStatus() {
    return request<GitHubStatus>("/api/v1/integrations/github/status");
  },
  githubStartOAuth() {
    return request<{ authorize_url: string }>(
      "/api/v1/integrations/github/oauth/start",
      { method: "POST" },
    );
  },
  githubConnect(accessToken: string) {
    return request<GitHubStatus>("/api/v1/integrations/github/connect", {
      method: "POST",
      body: JSON.stringify({ access_token: accessToken }),
    });
  },
  githubDisconnect() {
    return request<void>("/api/v1/integrations/github/disconnect", {
      method: "DELETE",
    });
  },
  githubRepos(q = "") {
    const query = q ? `?q=${encodeURIComponent(q)}` : "";
    return request<GitHubRepo[]>(`/api/v1/integrations/github/repos${query}`);
  },
  githubImportRepo(payload: {
    full_name: string;
    name?: string;
    clone_url: string;
    default_branch?: string;
    description?: string;
    run_scan?: boolean;
  }) {
    return request<{ project: Project; scan: ScanSummary | null }>(
      "/api/v1/integrations/github/import",
      { method: "POST", body: JSON.stringify(payload) },
    );
  },
  extensionsCatalog() {
    return request<{ repository_url: string; items: ExtensionCatalogItem[] }>(
      "/api/v1/extensions/catalog",
    );
  },
  listProjects() {
    return request<Project[]>("/api/v1/projects");
  },
  getProject(projectId: string) {
    return request<Project>(`/api/v1/projects/${projectId}`);
  },
  createProject(payload: {
    name: string;
    source_type: "local" | "git" | "zip";
    source_uri: string;
    description?: string;
  }) {
    return request<Project>("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  detectProjectLayers(projectId: string, allPhases = false) {
    return request<{
      project_name: string;
      detected_layers: string[];
      skipped_layers: string[];
      layers: Array<{
        order: number;
        layer: string;
        display_name: string;
        agent: string;
        detected: boolean;
        detection_reason: string;
        parameter_specs: Array<{
          key: string;
          label: string;
          param_type: "bool" | "int" | "float" | "string" | "enum" | "list";
          default: unknown;
          description: string;
          min_value?: number | null;
          max_value?: number | null;
          choices?: string[];
          unit?: string;
        }>;
        effective_parameters: Record<string, unknown>;
      }>;
    }>(`/api/v1/projects/${projectId}/detect-layers?all_phases=${allPhases}`);
  },
  triggerScan(
    projectId: string,
    payload: {
      mode?: "standard" | "multi_agent";
      selection_mode?: "auto" | "manual";
      selected_layers?: string[];
      layer_parameters?: Record<string, Record<string, unknown>>;
      all_phases?: boolean;
      run_async?: boolean;
    } = {},
  ) {
    return request<ScanSummary>(`/api/v1/projects/${projectId}/scans`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  listScans(projectId: string) {
    return request<ScanSummary[]>(`/api/v1/projects/${projectId}/scans`);
  },
  getScanDetail(scanId: string) {
    return request<ScanDetail>(`/api/v1/scans/${scanId}`);
  },
  getScanEvidence(scanId: string) {
    return request<EvidenceRecord[]>(`/api/v1/scans/${scanId}/evidence`);
  },
  getScanAiInterpretations(scanId: string) {
    return request<AIInterpretation[]>(
      `/api/v1/scans/${scanId}/ai-interpretations`,
    );
  },
  getScanFixPrompt(scanId: string) {
    return requestText(`/api/v1/scans/${scanId}/artifacts/prompt`);
  },
  planRemediation(projectId: string, allPhases = false) {
    return request<RemediationSession>(
      `/api/v1/projects/${projectId}/remediation/plan`,
      { method: "POST", body: JSON.stringify({ all_phases: allPhases }) },
    );
  },
  applyRemediation(
    projectId: string,
    approvedRules: string[],
    runRegressionTests = true,
  ) {
    return request<RemediationSession>(
      `/api/v1/projects/${projectId}/remediation/apply`,
      {
        method: "POST",
        body: JSON.stringify({
          approved_rules: approvedRules,
          run_regression_tests: runRegressionTests,
        }),
      },
    );
  },
};
