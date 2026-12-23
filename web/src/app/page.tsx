"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getStoredToken, ontrackApi, setStoredToken } from "@/lib/api";
import type { Project, User } from "@/types/ontrack";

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
    }
  }

  async function handleCreateProject(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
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
      setError(err instanceof Error ? err.message : "Could not create project.");
    }
  }

  async function handleLogout() {
    await ontrackApi.logout().catch(() => {});
    setStoredToken(null);
    setUser(null);
    setProjects([]);
  }

  if (loading) {
    return <p className="text-sm text-slate-400">Loading workspace...</p>;
  }

  if (!user) {
    return (
      <div className="mx-auto max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
        <div className="mb-4 flex gap-2">
          <button
            type="button"
            onClick={() => setAuthMode("login")}
            className={`flex-1 rounded-lg py-2 text-sm font-semibold ${
              authMode === "login"
                ? "bg-sky-500 text-slate-950"
                : "bg-slate-800 text-slate-300"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setAuthMode("register")}
            className={`flex-1 rounded-lg py-2 text-sm font-semibold ${
              authMode === "register"
                ? "bg-sky-500 text-slate-950"
                : "bg-slate-800 text-slate-300"
            }`}
          >
            Register
          </button>
        </div>

        <form onSubmit={handleAuthSubmit} className="space-y-4">
          {authMode === "register" && (
            <div>
              <label htmlFor="full-name" className="mb-1 block text-xs text-slate-400">
                Full Name
              </label>
              <input
                id="full-name"
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
          )}
          <div>
            <label htmlFor="email" className="mb-1 block text-xs text-slate-400">
              Email Address
            </label>
            <input
              id="email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="password" className="mb-1 block text-xs text-slate-400">
              Password (min 8 chars)
            </label>
            <input
              id="password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
            />
          </div>
          {error && (
            <p role="alert" className="text-xs text-rose-400">
              {error}
            </p>
          )}
          <button
            type="submit"
            className="w-full rounded-lg bg-sky-500 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400"
          >
            {authMode === "login" ? "Sign In" : "Create Account"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">
            Engineering Readiness Dashboard
          </h1>
          <p className="text-sm text-slate-400">
            Signed in as {user.full_name} ({user.email} · role: {user.role})
          </p>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-700"
        >
          Sign Out
        </button>
      </div>

      {error && (
        <p role="alert" className="rounded-lg bg-rose-950/60 p-3 text-sm text-rose-300">
          {error}
        </p>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <form
          onSubmit={handleCreateProject}
          className="space-y-3 rounded-xl border border-slate-700 bg-slate-900/70 p-5"
        >
          <h2 className="text-base font-semibold text-slate-100">
            Add Software Project
          </h2>
          <div>
            <label htmlFor="proj-name" className="mb-1 block text-xs text-slate-400">
              Project Name
            </label>
            <input
              id="proj-name"
              type="text"
              required
              value={projName}
              onChange={(e) => setProjName(e.target.value)}
              placeholder="vulnerable-shop"
              className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="proj-uri" className="mb-1 block text-xs text-slate-400">
              Repository URL or Local Path
            </label>
            <input
              id="proj-uri"
              type="text"
              required
              value={projUri}
              onChange={(e) => setProjUri(e.target.value)}
              placeholder="benchmarks/vulnerable_shop"
              className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="proj-type" className="mb-1 block text-xs text-slate-400">
              Source Type
            </label>
            <select
              id="proj-type"
              value={projType}
              onChange={(e) =>
                setProjType(e.target.value as "local" | "git" | "zip")
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm"
            >
              <option value="local">Local Directory</option>
              <option value="git">Git Repository</option>
              <option value="zip">ZIP Archive</option>
            </select>
          </div>
          <button
            type="submit"
            className="w-full rounded-lg bg-sky-500 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400"
          >
            Register Project
          </button>
        </form>

        <section className="space-y-3 lg:col-span-2">
          <h2 className="text-base font-semibold text-slate-100">
            Projects ({projects.length})
          </h2>
          {projects.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">
              Register a project to run 14-layer audits, multi-agent LangGraph
              reviews, and human-approved remediations.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {projects.map((p) => (
                <Link
                  key={p.id}
                  href={`/projects/${p.id}`}
                  className="rounded-xl border border-slate-700 bg-slate-900/70 p-5 transition hover:border-sky-400"
                >
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="font-semibold text-slate-100">{p.name}</h3>
                    <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-bold text-sky-300">
                      {p.latest_verdict ?? "UNSCANNED"}
                    </span>
                  </div>
                  <p className="mt-1 truncate font-mono text-xs text-slate-400">
                    {p.source_uri}
                  </p>
                  <p className="mt-3 text-xs text-slate-400">
                    {p.scan_count} scan(s) recorded
                  </p>
                </Link>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
