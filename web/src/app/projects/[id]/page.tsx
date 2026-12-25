"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { FindingsInspector } from "@/components/FindingsInspector";
import { LayerConfigPanel } from "@/components/LayerConfigPanel";
import { LayerMatrix } from "@/components/LayerMatrix";
import { RemediationReviewPanel } from "@/components/RemediationReviewPanel";
import { ontrackApi } from "@/lib/api";
import type {
  AIInterpretation,
  EvidenceRecord,
  Project,
  ReadinessVerdict,
  ScanDetail,
  ScanSummary,
} from "@/types/ontrack";

const VERDICT_THEME: Record<
  ReadinessVerdict,
  { border: string; badge: string; bar: string }
> = {
  READY: {
    border: "border-signal-pass/40",
    badge: "border-signal-pass/50 bg-signal-pass/15 text-signal-pass",
    bar: "bg-signal-pass",
  },
  CONDITIONAL: {
    border: "border-signal-warn/40",
    badge: "border-signal-warn/50 bg-signal-warn/15 text-signal-warn",
    bar: "bg-signal-warn",
  },
  NEEDS_VERIFICATION: {
    border: "border-line-strong",
    badge: "border-line-strong bg-surface-2 text-ink-2",
    bar: "bg-signal-info",
  },
  BLOCKED: {
    border: "border-signal-fail/40",
    badge: "border-signal-fail/50 bg-signal-fail/15 text-signal-fail",
    bar: "bg-signal-fail",
  },
};

export default function ProjectDetailPage() {
  const params = useParams<{ id: string }>();
  const projectId = params.id;

  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [aiRows, setAiRows] = useState<AIInterpretation[]>([]);
  const [fixPrompt, setFixPrompt] = useState<string>("");
  const [selectedLayer, setSelectedLayer] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScan = useCallback(async (scanId: string) => {
    const [detail, ev, ai, promptText] = await Promise.all([
      ontrackApi.getScanDetail(scanId),
      ontrackApi.getScanEvidence(scanId),
      ontrackApi.getScanAiInterpretations(scanId),
      ontrackApi.getScanFixPrompt(scanId).catch(() => ""),
    ]);
    setActiveScan(detail);
    setEvidence(ev);
    setAiRows(ai);
    setFixPrompt(promptText);
    setSelectedLayer(null);
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [proj, history] = await Promise.all([
        ontrackApi.getProject(projectId),
        ontrackApi.listScans(projectId),
      ]);
      setProject(proj);
      setScans(history);
      if (history.length > 0) {
        await loadScan(history[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load project.");
    }
  }, [loadScan, projectId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function trigger(
    mode: "standard" | "multi_agent",
    allPhases: boolean,
    extra?: {
      selection_mode?: "auto" | "manual";
      selected_layers?: string[];
      layer_parameters?: Record<string, Record<string, unknown>>;
    },
  ) {
    setBusy(true);
    setError(null);
    try {
      const created = await ontrackApi.triggerScan(projectId, {
        mode,
        all_phases: allPhases,
        run_async: false,
        ...extra,
      });
      await refresh();
      await loadScan(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed.");
    } finally {
      setBusy(false);
    }
  }

  const verdictStyle = activeScan?.verdict
    ? VERDICT_THEME[activeScan.verdict]
    : VERDICT_THEME.NEEDS_VERIFICATION;

  return (
    <div className="animate-panel-reveal space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line-subtle pb-5">
        <div>
          <Link
            href="/"
            className="font-mono text-xs text-ink-3 transition-colors hover:text-ink-1"
          >
            &larr; Portfolio
          </Link>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-ink-1">
            {project?.name ?? "Loading project..."}
          </h1>
          {project && (
            <p className="mt-1 font-mono text-xs text-ink-3">
              {project.source_uri}
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => trigger("standard", false)}
            className="btn-tactile rounded-lg bg-ink-1 px-4 py-2 text-xs font-semibold text-canvas hover:opacity-90 disabled:opacity-50"
          >
            {busy ? "Scanning..." : "Quick 14-Layer Scan"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => trigger("multi_agent", false)}
            className="btn-tactile rounded-lg border border-signal-ai/45 bg-signal-ai/15 px-4 py-2 text-xs font-semibold text-signal-ai hover:bg-signal-ai/25 disabled:opacity-50"
          >
            13-Agent LangGraph Audit
          </button>
        </div>
      </div>

      {error && (
        <p
          role="alert"
          className="rounded-lg border border-signal-fail/40 bg-signal-fail/10 px-4 py-3 text-sm text-signal-fail"
        >
          {error}
        </p>
      )}

      <LayerConfigPanel
        projectId={projectId}
        busy={busy}
        onRunConfiguredScan={(cfg) =>
          void trigger("standard", cfg.all_phases, {
            selection_mode: cfg.selection_mode,
            selected_layers: cfg.selected_layers,
            layer_parameters: cfg.layer_parameters,
          })
        }
      />

      {scans.length > 0 && (
        <section
          aria-label="Scan history"
          className="rounded-xl border border-line-subtle bg-surface-1 p-4"
        >
          <div className="mb-2.5 flex items-center justify-between">
            <h2 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-ink-3">
              Scan History ({scans.length})
            </h2>
          </div>
          <div className="flex flex-wrap gap-2">
            {scans.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => void loadScan(s.id)}
                className={`btn-tactile rounded-lg border px-3 py-1.5 font-mono text-xs tabular-nums ${
                  activeScan?.id === s.id
                    ? "border-ink-1 bg-surface-2 text-ink-1"
                    : "border-line-subtle bg-surface-well text-ink-3 hover:border-line-strong hover:text-ink-1"
                }`}
              >
                {s.id} · {s.mode} ·{" "}
                <strong className="text-ink-1">{s.verdict ?? s.status}</strong>{" "}
                ({s.findings_total})
              </button>
            ))}
          </div>
        </section>
      )}

      {activeScan && (
        <>
          <section
            aria-label="Release decision"
            className={`relative overflow-hidden rounded-xl border bg-surface-1 p-5 pl-6 ${verdictStyle.border}`}
          >
            <span
              aria-hidden="true"
              className={`absolute inset-y-0 left-0 w-1.5 ${verdictStyle.bar}`}
            />
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="max-w-3xl">
                <div className="font-mono text-[11px] uppercase tracking-wider text-ink-3">
                  Production Readiness Decision · Non-Numeric Release Gate
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-ink-1">
                  {activeScan.verdict_rationale}
                </p>
              </div>
              <span
                className={`shrink-0 rounded-full border px-3.5 py-1 font-mono text-xs font-bold ${verdictStyle.badge}`}
              >
                {activeScan.verdict ?? activeScan.status}
              </span>
            </div>

            <div className="mt-4 flex flex-wrap gap-x-5 gap-y-2 border-t border-line-subtle pt-3 font-mono text-xs tabular-nums text-ink-2">
              <span className="text-signal-fail">
                Critical: {activeScan.critical_count}
              </span>
              <span className="text-signal-warn">
                High: {activeScan.high_count}
              </span>
              <span>Medium: {activeScan.medium_count}</span>
              <span className="text-ink-3">Low: {activeScan.low_count}</span>
              <span className="text-signal-pass">
                Evidence: {activeScan.evidence_count}
              </span>
              <span className="text-signal-ai">
                AI Notes: {activeScan.ai_interpretation_count}
              </span>
              {activeScan.grounding_rate_pct !== null && (
                <span className="text-signal-pass">
                  Hallucination Eval:{" "}
                  {activeScan.hallucination_passed ? "GROUNDED" : "FLAGGED"} (
                  {activeScan.grounding_rate_pct.toFixed(1)}%)
                </span>
              )}
            </div>
          </section>

          <LayerMatrix
            layers={activeScan.layers}
            selectedLayer={selectedLayer}
            onSelectLayer={setSelectedLayer}
          />

          <FindingsInspector
            findings={activeScan.findings}
            evidence={evidence}
            aiInterpretations={aiRows}
            selectedLayer={selectedLayer}
            fixPrompt={fixPrompt}
            scanId={activeScan.id}
          />
        </>
      )}

      {project?.source_type === "local" && (
        <RemediationReviewPanel
          projectId={projectId}
          onApplied={() => void refresh()}
        />
      )}
    </div>
  );
}
