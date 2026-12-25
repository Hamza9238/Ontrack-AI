"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getStoredToken, ontrackApi, setStoredToken } from "@/lib/api";
import type { Project, ReadinessVerdict, User } from "@/types/ontrack";

const VERDICT_META: Record<
  ReadinessVerdict | "UNSCANNED",
  { badge: string; bar: string; label: string }
> = {
  READY: {
    badge: "border-signal-pass/40 bg-signal-pass/15 text-signal-pass",
    bar: "bg-signal-pass",
    label: "READY",
  },
  CONDITIONAL: {
    badge: "border-signal-warn/40 bg-signal-warn/15 text-signal-warn",
    bar: "bg-signal-warn",
    label: "CONDITIONAL",
  },
  NEEDS_VERIFICATION: {
    badge: "border-line-strong bg-surface-2 text-ink-2",
    bar: "bg-signal-info",
    label: "NEEDS VERIFICATION",
  },
  BLOCKED: {
    badge: "border-signal-fail/40 bg-signal-fail/15 text-signal-fail",
    bar: "bg-signal-fail",
    label: "BLOCKED",
  },
  UNSCANNED: {
    badge: "border-line-subtle bg-surface-2 text-ink-3",
    bar: "bg-line-strong",
    label: "UNSCANNED",
  },
};

export default function DashboardHomePage() {
  const [user, setUser] = useState<User | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [projName, setProjName] = useState("");
  const [projUri, setProjUri] = useState("");
  const [projType, setProjType] = useState<"local" | "git" | "zip">("local");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [loading, setLoading] = useState(true);

  async function hydrate() {
    if (!getStoredToken()) {
      setLoading(false);
      return;
    }
    try {
      const me = await ontrackApi.me();
      setUser(me);
      setProjects(await ontrackApi.listProjects());
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void hydrate();
  }, []);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const bundle =
        authMode === "login"
          ? await ontrackApi.login({ email, password })
          : await ontrackApi.register({
              email,
              password,
              full_name: fullName,
            });
      setStoredToken(bundle.access_token);
      setUser(bundle.user);
      setProjects(await ontrackApi.listProjects());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCreateProject(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await ontrackApi.createProject({
        name: projName,
        source_type: projType,
        source_uri: projUri,
      });
      setProjName("");
      setProjUri("");
      setProjects(await ontrackApi.listProjects());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add project.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLogout() {
    await ontrackApi.logout().catch(() => {});
    setStoredToken(null);
    setUser(null);
    setProjects([]);
  }

  if (loading) {
    return (
      <div className="space-y-6" aria-busy="true" aria-label="Loading workspace">
        <div className="h-10 w-72 rounded-lg skeleton-bar" />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="h-24 rounded-xl skeleton-bar" />
          <div className="h-24 rounded-xl skeleton-bar" />
          <div className="h-24 rounded-xl skeleton-bar" />
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="animate-panel-reveal mx-auto grid max-w-5xl grid-cols-1 gap-8 py-6 lg:grid-cols-12 lg:items-center">
        <section className="space-y-6 lg:col-span-7">
          <div className="inline-flex items-center gap-2 rounded-full border border-line-subtle bg-surface-1 px-3 py-1 font-mono text-xs text-ink-2">
            <span className="h-1.5 w-1.5 rounded-full bg-signal-pass" />
            14-Layer Evidence-Backed Verification
          </div>
          <h1 className="font-display text-3xl font-bold tracking-tight text-ink-1 sm:text-4xl">
            Know what was actually verified before you ship.
          </h1>
          <p className="max-w-xl text-sm leading-relaxed text-ink-2">
            OnTrack AI inspects architecture, APIs, databases, auth, containers,
            CI/CD, observability, testing, and scaling — separating deterministic
            SHA-256 tool evidence from AI commentary and enforcing non-numeric
            release gates.
          </p>

          <div className="rounded-xl border border-line-subtle bg-surface-1 p-4">
            <div className="mb-2.5 flex items-center justify-between font-mono text-[11px] text-ink-3">
              <span>14-LAYER TELEMETRY PREVIEW</span>
              <span className="tabular-nums">6 HONEST STATES</span>
            </div>
            <div className="grid grid-cols-7 gap-1.5 sm:grid-cols-14">
              {[
                "bg-signal-pass",
                "bg-signal-warn",
                "bg-signal-pass",
                "bg-signal-fail",
                "bg-signal-warn",
                "bg-signal-fail",
                "bg-signal-info/50",
                "bg-signal-pass",
                "bg-signal-fail",
                "bg-line-strong",
                "bg-signal-warn",
                "bg-signal-info/50",
                "bg-signal-pass",
                "bg-signal-warn",
              ].map((cls, i) => (
                <div
                  key={i}
                  className="flex flex-col items-center gap-1 rounded border border-line-subtle bg-surface-2 px-1 py-2"
                >
                  <span className={`h-2 w-full rounded-sm ${cls}`} />
                  <span className="font-mono text-[10px] tabular-nums text-ink-3">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-line-subtle bg-surface-1 p-6 lg:col-span-5">
          <div
            role="tablist"
            aria-label="Authentication mode"
            className="mb-5 grid grid-cols-2 rounded-lg border border-line-subtle bg-surface-well p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={authMode === "login"}
              onClick={() => {
                setAuthMode("login");
                setError(null);
              }}
              className={`btn-tactile rounded-md py-2 text-xs font-semibold ${
                authMode === "login"
                  ? "bg-ink-1 text-canvas"
                  : "text-ink-2 hover:text-ink-1"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={authMode === "register"}
              onClick={() => {
                setAuthMode("register");
                setError(null);
              }}
              className={`btn-tactile rounded-md py-2 text-xs font-semibold ${
                authMode === "register"
                  ? "bg-ink-1 text-canvas"
                  : "text-ink-2 hover:text-ink-1"
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleAuthSubmit} className="space-y-4">
            {authMode === "register" && (
              <div>
                <label
                  htmlFor="full-name"
                  className="mb-1.5 block text-xs font-medium text-ink-2"
                >
                  Full name
                </label>
                <input
                  id="full-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2.5 text-sm text-ink-1 placeholder:text-ink-3 focus:border-line-strong"
                />
              </div>
            )}
            <div>
              <label
                htmlFor="email"
                className="mb-1.5 block text-xs font-medium text-ink-2"
              >
                Work email
              </label>
              <input
                id="email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="engineer@company.com"
                className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2.5 text-sm text-ink-1 placeholder:text-ink-3 focus:border-line-strong"
              />
            </div>
            <div>
              <label
                htmlFor="password"
                className="mb-1.5 block text-xs font-medium text-ink-2"
              >
                Password
              </label>
              <input
                id="password"
                type="password"
                required
                minLength={8}
                autoComplete={
                  authMode === "login" ? "current-password" : "new-password"
                }
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2.5 text-sm text-ink-1 placeholder:text-ink-3 focus:border-line-strong"
              />
            </div>
            {error && (
              <p
                role="alert"
                className="rounded-lg border border-signal-fail/40 bg-signal-fail/10 px-3 py-2 text-xs text-signal-fail"
              >
                {error}
              </p>
            )}
            <button
              type="submit"
              disabled={submitting}
              className="btn-tactile w-full rounded-lg bg-ink-1 py-2.5 text-sm font-semibold text-canvas hover:opacity-90 disabled:opacity-50"
            >
              {submitting
                ? "Verifying..."
                : authMode === "login"
                  ? "Sign In to Console"
                  : "Create Workspace Account"}
            </button>
          </form>
        </section>
      </div>
    );
  }

  const blockedCount = projects.filter((p) => p.latest_verdict === "BLOCKED").length;
  const readyCount = projects.filter((p) => p.latest_verdict === "READY").length;
  const totalScans = projects.reduce((sum, p) => sum + p.scan_count, 0);

  return (
    <div className="animate-panel-reveal space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line-subtle pb-5">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-wider text-ink-3">
            Workspace Overview
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-ink-1">
            Engineering Readiness Portfolio
          </h1>
          <p className="mt-1 text-xs text-ink-2">
            Signed in as <span className="text-ink-1">{user.full_name}</span> (
            <span className="font-mono text-ink-3">{user.role}</span>)
          </p>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="btn-tactile rounded-lg border border-line-subtle bg-surface-1 px-3.5 py-2 text-xs font-medium text-ink-2 hover:border-line-strong hover:text-ink-1"
        >
          Sign Out
        </button>
      </div>

      {/* Compact telemetry strip */}
      <section aria-label="Portfolio summary" className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-line-subtle bg-surface-1 p-4">
          <div className="font-mono text-[11px] uppercase text-ink-3">Projects</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-ink-1">
            {projects.length}
          </div>
        </div>
        <div className="rounded-xl border border-line-subtle bg-surface-1 p-4">
          <div className="font-mono text-[11px] uppercase text-ink-3">Release Ready</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-signal-pass">
            {readyCount}
          </div>
        </div>
        <div className="rounded-xl border border-line-subtle bg-surface-1 p-4">
          <div className="font-mono text-[11px] uppercase text-ink-3">Blocked</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-signal-fail">
            {blockedCount}
          </div>
        </div>
        <div className="rounded-xl border border-line-subtle bg-surface-1 p-4">
          <div className="font-mono text-[11px] uppercase text-ink-3">Total Scans</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-ink-1">
            {totalScans}
          </div>
        </div>
      </section>

      {error && (
        <p
          role="alert"
          className="rounded-lg border border-signal-fail/40 bg-signal-fail/10 px-4 py-3 text-sm text-signal-fail"
        >
          {error}
        </p>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={handleCreateProject}
          className="space-y-4 self-start rounded-xl border border-line-subtle bg-surface-1 p-5 lg:col-span-4"
        >
          <div>
            <h2 className="font-display text-base font-semibold text-ink-1">
              Register Project
            </h2>
            <p className="mt-0.5 text-xs text-ink-3">
              Point OnTrack AI at a local workspace, Git URL, or ZIP archive.
            </p>
          </div>
          <div>
            <label
              htmlFor="proj-name"
              className="mb-1.5 block text-xs font-medium text-ink-2"
            >
              Project name
            </label>
            <input
              id="proj-name"
              type="text"
              required
              value={projName}
              onChange={(e) => setProjName(e.target.value)}
              placeholder="vulnerable-shop"
              className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2 text-sm text-ink-1 placeholder:text-ink-3"
            />
          </div>
          <div>
            <label
              htmlFor="proj-uri"
              className="mb-1.5 block text-xs font-medium text-ink-2"
            >
              Path or repository URL
            </label>
            <input
              id="proj-uri"
              type="text"
              required
              value={projUri}
              onChange={(e) => setProjUri(e.target.value)}
              placeholder="benchmarks/vulnerable_shop"
              className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2 font-mono text-xs text-ink-1 placeholder:text-ink-3"
            />
          </div>
          <div>
            <label
              htmlFor="proj-type"
              className="mb-1.5 block text-xs font-medium text-ink-2"
            >
              Source type
            </label>
            <select
              id="proj-type"
              value={projType}
              onChange={(e) =>
                setProjType(e.target.value as "local" | "git" | "zip")
              }
              className="w-full rounded-lg border border-line-subtle bg-surface-well px-3 py-2 text-sm text-ink-1"
            >
              <option value="local">Local directory</option>
              <option value="git">Git repository</option>
              <option value="zip">ZIP archive</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="btn-tactile w-full rounded-lg bg-ink-1 py-2.5 text-xs font-semibold text-canvas hover:opacity-90 disabled:opacity-50"
          >
            {submitting ? "Adding..." : "Add Project"}
          </button>
        </form>

        <section className="space-y-3 lg:col-span-8">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-semibold text-ink-1">
              Tracked Repositories{" "}
              <span className="ml-1 font-mono text-xs tabular-nums text-ink-3">
                ({projects.length})
              </span>
            </h2>
          </div>

          {projects.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line-strong bg-surface-1/50 p-10 text-center">
              <p className="text-sm font-medium text-ink-2">
                No repositories registered yet
              </p>
              <p className="mt-1 text-xs text-ink-3">
                Add a project on the left to auto-detect its engineering layers,
                tune testing parameters, and run evidence-backed audits.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {projects.map((p) => {
                const vKey = p.latest_verdict ?? "UNSCANNED";
                const meta = VERDICT_META[vKey];
                return (
                  <Link
                    key={p.id}
                    href={`/projects/${p.id}`}
                    className="card-interactive group relative overflow-hidden rounded-xl border border-line-subtle bg-surface-1 p-5 pl-6"
                  >
                    <span
                      aria-hidden="true"
                      className={`absolute inset-y-0 left-0 w-1 ${meta.bar}`}
                    />
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="font-display text-base font-semibold text-ink-1 group-hover:text-white">
                        {p.name}
                      </h3>
                      <span
                        className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${meta.badge}`}
                      >
                        {meta.label}
                      </span>
                    </div>
                    <p className="mt-1.5 truncate font-mono text-xs text-ink-3">
                      {p.source_uri}
                    </p>
                    <div className="mt-4 flex items-center justify-between border-t border-line-subtle pt-3 font-mono text-[11px] text-ink-3">
                      <span className="tabular-nums">
                        {p.scan_count} scan{p.scan_count === 1 ? "" : "s"}
                      </span>
                      <span className="text-ink-2 transition-transform duration-150 ease-out-expo group-hover:translate-x-0.5">
                        Inspect &rarr;
                      </span>
                    </div>
                  </Link>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
