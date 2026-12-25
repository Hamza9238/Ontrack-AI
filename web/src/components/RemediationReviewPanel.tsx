"use client";

import { useState } from "react";
import { ontrackApi } from "@/lib/api";
import type { RemediationSession } from "@/types/ontrack";

interface RemediationReviewPanelProps {
  projectId: string;
  onApplied?: () => void;
}

function ColorizedDiff({ diff }: { diff: string }) {
  const lines = diff.split("\n");
  return (
    <pre className="mt-2.5 max-h-60 overflow-auto rounded-md border border-line-subtle bg-canvas p-3 font-mono text-[11px] leading-5">
      {lines.map((line, i) => {
        let cls = "text-ink-2";
        if (line.startsWith("+++") || line.startsWith("---")) {
          cls = "text-ink-3 font-semibold";
        } else if (line.startsWith("@@")) {
          cls = "text-signal-warn";
        } else if (line.startsWith("+")) {
          cls = "bg-signal-pass/12 text-signal-pass";
        } else if (line.startsWith("-")) {
          cls = "bg-signal-fail/12 text-signal-fail";
        }
        return (
          <div key={i} className={`px-1.5 ${cls}`}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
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
    <section
      aria-label="Human-approved remediation diffs"
      className="rounded-xl border border-line-subtle bg-surface-1 p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="font-display text-base font-semibold text-ink-1">
            Approval-Gated Remediation Engine
          </h2>
          <p className="mt-0.5 text-xs text-ink-2">
            No file is modified without explicit approval. Every approved patch
            is verified by QA regression tests (auto-rollback on regression) and
            re-audited across affected layers.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handlePlan}
            className="btn-tactile rounded-lg border border-line-strong bg-surface-2 px-3.5 py-2 text-xs font-semibold text-ink-1 hover:border-ink-2 disabled:opacity-50"
          >
            {busy ? "Generating Diffs..." : "Preview Dry-Run Diffs"}
          </button>
          {session?.dry_run && selectedRules.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={handleApply}
              className="btn-tactile rounded-lg bg-signal-pass px-3.5 py-2 text-xs font-semibold text-canvas hover:opacity-90 disabled:opacity-50"
            >
              Approve &amp; Apply ({selectedRules.length})
            </button>
          )}
        </div>
      </div>

      {error && (
        <p
          role="alert"
          className="mt-3 rounded-lg border border-signal-fail/40 bg-signal-fail/10 px-3 py-2 text-xs text-signal-fail"
        >
          {error}
        </p>
      )}

      {session && (
        <div className="animate-panel-reveal mt-4 space-y-3">
          <div className="flex flex-wrap gap-4 rounded-lg border border-line-subtle bg-surface-well px-4 py-2.5 font-mono text-xs tabular-nums text-ink-2">
            <span>
              MODE:{" "}
              <strong className="text-ink-1">
                {session.dry_run ? "DRY-RUN" : "VERIFIED APPLY"}
              </strong>
            </span>
            <span>
              FINDINGS: {session.findings_before} &rarr; {session.findings_after}
            </span>
            <span>PROPOSED: {session.patches_proposed}</span>
            <span className="text-signal-pass">
              VERIFIED FIXED: {session.patches_verified_fixed}
            </span>
            <span className="text-signal-fail">
              ROLLED BACK: {session.patches_rolled_back}
            </span>
            <span>SUCCESS: {session.patch_success_rate_pct}%</span>
          </div>

          {patches.map((patch) => {
            const outcome = outcomes.find((o) => o.patch_id === patch.patch_id);
            const checked = selectedRules.includes(patch.rule_id);
            return (
              <div
                key={patch.patch_id}
                className="rounded-lg border border-line-subtle bg-surface-well p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    {session.dry_run && (
                      <button
                        type="button"
                        role="switch"
                        aria-checked={checked}
                        aria-label={`Approve ${patch.rule_id}`}
                        onClick={() => toggleRule(patch.rule_id)}
                        className={`inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors duration-150 ${
                          checked ? "bg-signal-pass" : "bg-line-strong"
                        }`}
                      >
                        <span
                          className={`h-4 w-4 rounded-full bg-canvas transition-transform duration-150 ease-out-expo ${
                            checked ? "translate-x-4" : "translate-x-0"
                          }`}
                        />
                      </button>
                    )}
                    <span className="font-mono text-xs font-semibold text-ink-1">
                      {patch.patch_id} · {patch.rule_id}
                    </span>
                    <span className="text-xs text-ink-2">{patch.summary}</span>
                  </div>

                  {outcome && (
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                        outcome.status === "verified_fixed"
                          ? "border-signal-pass/40 bg-signal-pass/15 text-signal-pass"
                          : outcome.rolled_back
                            ? "border-signal-fail/40 bg-signal-fail/15 text-signal-fail"
                            : "border-line-strong bg-surface-2 text-ink-2"
                      }`}
                    >
                      {outcome.status}
                    </span>
                  )}
                </div>

                {patch.edits.map((ed) => (
                  <ColorizedDiff key={ed.file_path} diff={ed.unified_diff} />
                ))}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
