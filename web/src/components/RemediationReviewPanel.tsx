"use client";

import { useState } from "react";
import { ontrackApi } from "@/lib/api";
import type { RemediationSession } from "@/types/ontrack";

interface RemediationReviewPanelProps {
  projectId: string;
  onApplied?: () => void;
}

export function RemediationReviewPanel({
  projectId,
  onApplied,
}: RemediationReviewPanelProps) {
  const [session, setSession] = useState<RemediationSession | null>(null);
  const [selectedRules, setSelectedRules] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handlePlan() {
    setBusy(true);
    setError(null);
    try {
      const res = await ontrackApi.planRemediation(projectId, false);
      setSession(res);
      setSelectedRules([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to plan patches.");
    } finally {
      setBusy(false);
    }
  }

  async function handleApply() {
    if (selectedRules.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const res = await ontrackApi.applyRemediation(
        projectId,
        selectedRules,
        true,
      );
      setSession(res);
      setSelectedRules([]);
      onApplied?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to apply patches.");
    } finally {
      setBusy(false);
    }
  }

  function toggleRule(ruleId: string) {
    setSelectedRules((prev) =>
      prev.includes(ruleId)
        ? prev.filter((r) => r !== ruleId)
        : [...prev, ruleId],
    );
  }

  const patches = session?.report.patches ?? [];
  const outcomes = session?.report.outcomes ?? [];

  return (
    <section className="rounded-xl border border-slate-700 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Phase 10 Remediation — Human-Approved Unified Diffs
          </h2>
          <p className="text-xs text-slate-400">
            Patches are never applied automatically. Review diffs, approve
            specific rules, and let QA regression + security re-verification
            validate every change.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handlePlan}
            className="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {busy ? "Working..." : "Generate Dry-Run Plan"}
          </button>
          {session?.dry_run && selectedRules.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={handleApply}
              className="rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
            >
              Approve &amp; Apply ({selectedRules.length})
            </button>
          )}
        </div>
      </div>

      {error && (
        <p role="alert" className="mt-3 text-sm text-rose-400">
          {error}
        </p>
      )}

      {session && (
        <div className="mt-4 space-y-3">
          <div className="flex flex-wrap gap-4 rounded-lg bg-slate-950/60 p-3 text-xs text-slate-300">
            <span>
              Mode: <strong>{session.dry_run ? "DRY-RUN" : "APPLIED"}</strong>
            </span>
            <span>
              Findings: {session.findings_before} -&gt; {session.findings_after}
            </span>
            <span>Proposed: {session.patches_proposed}</span>
            <span>Verified Fixed: {session.patches_verified_fixed}</span>
            <span>Rolled Back: {session.patches_rolled_back}</span>
            <span>Success Rate: {session.patch_success_rate_pct}%</span>
          </div>

          {patches.map((patch) => {
            const outcome = outcomes.find((o) => o.patch_id === patch.patch_id);
            const checked = selectedRules.includes(patch.rule_id);
            return (
              <div
                key={patch.patch_id}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="flex cursor-pointer items-center gap-2 text-sm font-semibold text-slate-100">
                    {session.dry_run && (
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleRule(patch.rule_id)}
                        className="h-4 w-4 rounded border-slate-600"
                      />
                    )}
                    <span>
                      {patch.patch_id} | {patch.rule_id} — {patch.summary}
                    </span>
                  </label>
                  {outcome && (
                    <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-semibold uppercase text-sky-300">
                      {outcome.status}
                    </span>
                  )}
                </div>
                {patch.edits.map((ed) => (
                  <pre
                    key={ed.file_path}
                    className="mt-2 max-h-56 overflow-auto rounded bg-black/80 p-3 text-xs text-slate-300"
                  >
                    {ed.unified_diff}
                  </pre>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
