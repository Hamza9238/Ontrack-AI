"use client";

import { useCallback, useEffect, useState } from "react";
import { ontrackApi } from "@/lib/api";
import type { GitHubRepo, GitHubStatus } from "@/types/ontrack";

interface Props {
  onImported: () => Promise<void> | void;
}

export function GitHubRepoPicker({ onImported }: Props) {
  const [status, setStatus] = useState<GitHubStatus | null>(null);
  const [repos, setRepos] = useState<GitHubRepo[]>([]);
  const [pat, setPat] = useState("");
  const [search, setSearch] = useState("");
  const [busyRepo, setBusyRepo] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadRepos = useCallback(async () => {
    try {
      setError(null);
      setRepos(await ontrackApi.githubRepos());
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load GitHub repos.",
      );
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const st = await ontrackApi.githubStatus();
      setStatus(st);
      if (st.connected) await loadRepos();
      else setRepos([]);
    } catch {
      setStatus(null);
    }
  }, [loadRepos]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  async function handleConnectPat(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await ontrackApi.githubConnect(pat);
      setPat("");
      await refreshStatus();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "GitHub connection failed.",
      );
    }
  }

  async function handleOAuth() {
    setError(null);
    try {
      const { authorize_url } = await ontrackApi.githubStartOAuth();
      window.location.href = authorize_url;
    } catch (err) {
      setError(err instanceof Error ? err.message : "GitHub OAuth failed.");
    }
  }

  async function handleDisconnect() {
    await ontrackApi.githubDisconnect();
    await refreshStatus();
  }

  async function handleImport(repo: GitHubRepo, runScan: boolean) {
    setBusyRepo(repo.full_name);
    setError(null);
    try {
      await ontrackApi.githubImportRepo({
        full_name: repo.full_name,
        name: repo.name,
        clone_url: repo.clone_url,
        default_branch: repo.default_branch,
        description: repo.description,
        run_scan: runScan,
      });
      await onImported();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Import failed.");
    } finally {
      setBusyRepo(null);
    }
  }

  const filtered = search.trim()
    ? repos.filter(
        (r) =>
          r.full_name.toLowerCase().includes(search.toLowerCase()) ||
          r.description.toLowerCase().includes(search.toLowerCase()),
      )
    : repos;

  return (
    <section className="space-y-4 rounded-xl border border-line-subtle bg-surface-1 p-5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h2 className="font-display text-base font-semibold text-ink-1">
            GitHub Repositories
          </h2>
          <p className="mt-0.5 text-xs text-ink-3">
            Connect GitHub directly to select and audit repositories.
          </p>
        </div>
        <span
          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
            status?.connected
              ? "border-signal-pass/40 bg-signal-pass/15 text-signal-pass"
              : "border-line-strong bg-surface-2 text-ink-3"
          }`}
        >
          {status?.connected ? "Connected" : "Disconnected"}
        </span>
      </div>

      {error && (
        <p className="rounded-lg border border-signal-fail/40 bg-signal-fail/10 px-3 py-2 text-xs text-signal-fail">
          {error}
        </p>
      )}

      {!status?.connected ? (
        <div className="space-y-3">
          {status?.oauth_configured && (
            <button
              type="button"
              onClick={handleOAuth}
              className="btn-tactile w-full rounded-lg border border-line-strong bg-surface-2 py-2 text-xs font-semibold text-ink-1"
            >
              Connect with GitHub OAuth
            </button>
          )}
          <form onSubmit={handleConnectPat} className="space-y-2.5">
            <label
              htmlFor="gh-pat"
              className="block text-xs font-medium text-ink-2"
            >
              GitHub Personal Access Token (<code>repo</code>,{" "}
              <code>read:user</code>)
            </label>
            <input
              id="gh-pat"
              type="password"
              required
              value={pat}
              onChange={(e) => setPat(e.target.value)}
              placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
              className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2 font-mono text-xs text-ink-1 placeholder:text-ink-3"
            />
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                className="btn-tactile rounded-lg bg-ink-1 px-3.5 py-2 text-xs font-semibold text-canvas"
              >
                Connect GitHub
              </button>
              <a
                href="https://github.com/settings/tokens/new?scopes=repo,read:user&description=OnTrack+AI"
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-ink-3 hover:text-ink-1 hover:underline"
              >
                Create token on GitHub &rarr;
              </a>
            </div>
          </form>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-xs text-ink-2">
              @{status.username}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => void loadRepos()}
                className="btn-tactile rounded-md border border-line-subtle bg-surface-2 px-2.5 py-1 text-xs text-ink-1"
              >
                Refresh
              </button>
              <button
                type="button"
                onClick={() => void handleDisconnect()}
                className="btn-tactile rounded-md border border-signal-fail/40 bg-signal-fail/10 px-2.5 py-1 text-xs text-signal-fail"
              >
                Disconnect
              </button>
            </div>
          </div>

          <input
            type="search"
            aria-label="Filter GitHub repositories"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter owner/repo..."
            className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2 text-xs text-ink-1 placeholder:text-ink-3"
          />

          <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
            {filtered.length === 0 ? (
              <p className="text-xs text-ink-3">No repositories matched.</p>
            ) : (
              filtered.map((r) => (
                <div
                  key={r.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line-subtle bg-surface-well px-3 py-2"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-semibold text-ink-1">
                        {r.full_name}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                          r.private
                            ? "border-signal-warn/40 text-signal-warn"
                            : "border-line-strong text-ink-3"
                        }`}
                      >
                        {r.private ? "Private" : "Public"}
                      </span>
                    </div>
                    <p className="font-mono text-[10px] text-ink-3">
                      {r.language || "unknown"} · {r.default_branch}
                    </p>
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      disabled={busyRepo === r.full_name}
                      onClick={() => void handleImport(r, false)}
                      className="btn-tactile rounded border border-line-subtle bg-surface-2 px-2 py-1 text-[11px] font-medium text-ink-1 disabled:opacity-50"
                    >
                      Import
                    </button>
                    <button
                      type="button"
                      disabled={busyRepo === r.full_name}
                      onClick={() => void handleImport(r, true)}
                      className="btn-tactile rounded bg-signal-pass px-2 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
                    >
                      {busyRepo === r.full_name ? "..." : "Scan"}
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </section>
  );
}
