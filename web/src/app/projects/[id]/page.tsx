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
  ScanDetail,
  ScanSummary,
} from "@/types/ontrack";

export default function ProjectDetailPage() {
  const params = useParams<{ id: string }>();
  const projectId = params.id;

  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [aiRows, setAiRows] = useState<AIInterpretation[]>([]);
  const [selectedLayer, setSelectedLayer] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScan = useCallback(async (scanId: string) => {
    const [detail, ev, ai] = await Promise.all([
      ontrackApi.getScanDetail(scanId),
      ontrackApi.getScanEvidence(scanId),
      ontrackApi.getScanAiInterpretations(scanId),
    ]);
    setActiveScan(detail);
    setEvidence(ev);
    setAiRows(ai);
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <Link href="/" className="text-xs text-sky-400 hover:underline">
            &larr; All Projects
          </Link>
          <h1 className="mt-1 text-2xl font-bold text-slate-100">
            {project?.name ?? "Loading project..."}
          </h1>
          {project && (
            <p className="font-mono text-xs text-slate-400">
              {project.source_uri}
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => trigger("standard", false)}
            className="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {busy ? "Running..." : "Run 14-Layer Scan"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => trigger("multi_agent", false)}
            className="rounded-lg bg-purple-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-purple-400 disabled:opacity-50"
          >
            Run 13-Agent LangGraph Audit
          </button>
        </div>
      </div>

      {error && (
        <p role="alert" className="rounded-lg bg-rose-950/60 p-3 text-sm text-rose-300">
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
        <section className="rounded-xl border border-slate-700 bg-slate-900/70 p-4">
          <h2 className="mb-2 text-sm font-semibold text-slate-200">
            Scan History ({scans.length})
          </h2>
          <div className="flex flex-wrap gap-2">
            {scans.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => void loadScan(s.id)}
                className={`rounded-lg border px-3 py-1.5 text-xs ${
                  activeScan?.id === s.id
                    ? "border-sky-400 bg-slate-800 text-slate-100"
                    : "border-slate-700 bg-slate-950/60 text-slate-400 hover:border-slate-500"
                }`}
              >
                {s.id} · {s.mode} · <strong>{s.verdict ?? s.status}</strong> (
                {s.findings_total})
              </button>
            ))}
          </div>
        </section>
      )}

      {activeScan && (
        <>
          <section className="rounded-xl border border-slate-700 bg-slate-900 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs uppercase tracking-wider text-slate-400">
                  Production Readiness Decision (Non-Numeric Release Gate)
                </div>
                <p className="mt-1 text-sm text-slate-200">
                  {activeScan.verdict_rationale}
                </p>
              </div>
              <span className="rounded-full bg-slate-800 px-4 py-1.5 text-sm font-bold text-sky-300">
                {activeScan.verdict ?? activeScan.status}
              </span>
            </div>
            <div className="mt-4 flex flex-wrap gap-4 text-xs text-slate-400">
              <span>Critical: {activeScan.critical_count}</span>
              <span>High: {activeScan.high_count}</span>
              <span>Medium: {activeScan.medium_count}</span>
              <span>Low: {activeScan.low_count}</span>
              <span>Evidence Records: {activeScan.evidence_count}</span>
              <span>AI Interpretations: {activeScan.ai_interpretation_count}</span>
              {activeScan.grounding_rate_pct !== null && (
                <span className="text-emerald-300">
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
