"use client";

import { useState } from "react";
import type {
  AIInterpretation,
  EvidenceRecord,
  Finding,
  Severity,
} from "@/types/ontrack";

const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-rose-600/30 text-rose-200 border-rose-500/50",
  high: "bg-orange-500/25 text-orange-200 border-orange-500/50",
  medium: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-200 border-sky-500/40",
  info: "bg-slate-600/30 text-slate-300 border-slate-500/40",
};

interface FindingsInspectorProps {
  findings: Finding[];
  evidence: EvidenceRecord[];
  aiInterpretations: AIInterpretation[];
  selectedLayer: string | null;
}

export function FindingsInspector({
  findings,
  evidence,
  aiInterpretations,
  selectedLayer,
}: FindingsInspectorProps) {
  const [activeTab, setActiveTab] = useState<"findings" | "evidence" | "ai">(
    "findings",
  );
  const [severityFilter, setSeverityFilter] = useState<string>("all");

  const filteredFindings = findings.filter((f) => {
    if (selectedLayer && f.layer !== selectedLayer) return false;
    if (severityFilter !== "all" && f.severity !== severityFilter) return false;
    return true;
  });

  const filteredEvidence = selectedLayer
    ? evidence.filter((e) => e.layer === selectedLayer)
    : evidence;

  return (
    <section className="rounded-xl border border-slate-700 bg-slate-900/70 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-2" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "findings"}
            onClick={() => setActiveTab("findings")}
            className={`rounded-lg px-3 py-1.5 text-sm font-medium ${
              activeTab === "findings"
                ? "bg-sky-500 text-slate-950"
                : "bg-slate-800 text-slate-300 hover:bg-slate-700"
            }`}
          >
            Findings ({filteredFindings.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "evidence"}
            onClick={() => setActiveTab("evidence")}
            className={`rounded-lg px-3 py-1.5 text-sm font-medium ${
              activeTab === "evidence"
                ? "bg-emerald-500 text-slate-950"
                : "bg-slate-800 text-slate-300 hover:bg-slate-700"
            }`}
          >
            Deterministic Evidence ({filteredEvidence.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "ai"}
            onClick={() => setActiveTab("ai")}
            className={`rounded-lg px-3 py-1.5 text-sm font-medium ${
              activeTab === "ai"
                ? "bg-purple-500 text-slate-950"
                : "bg-slate-800 text-slate-300 hover:bg-slate-700"
            }`}
          >
            AI Interpretations ({aiInterpretations.length})
          </button>
        </div>

        {activeTab === "findings" && (
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="severity-select" className="text-slate-400">
              Severity:
            </label>
            <select
              id="severity-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200"
            >
              <option value="all">All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        )}
      </div>

      {activeTab === "findings" && (
        <div className="space-y-3">
          {filteredFindings.length === 0 ? (
            <p className="text-sm text-slate-400">
              No findings match the current filter.
            </p>
          ) : (
            filteredFindings.map((f) => (
              <article
                key={f.finding_id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-2 py-0.5 text-xs font-bold uppercase ${SEV_STYLE[f.severity]}`}
                  >
                    {f.severity}
                  </span>
                  <span className="font-mono text-xs text-sky-400">
                    {f.rule_id}
                  </span>
                  <h3 className="font-semibold text-slate-100">{f.title}</h3>
                  <span className="ml-auto text-xs text-slate-400">
                    {f.layer}
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-300">{f.description}</p>
                <p className="mt-2 text-xs text-emerald-300">
                  <strong>Recommendation:</strong> {f.recommendation}
                </p>
                {f.evidence_ids.length > 0 && (
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    Evidence IDs: {f.evidence_ids.join(", ")}
                  </p>
                )}
              </article>
            ))
          )}
        </div>
      )}

      {activeTab === "evidence" && (
        <div className="space-y-3">
          <p className="text-xs text-emerald-300/90">
            Deterministic tool output stored independently from AI commentary,
            each sealed with a SHA-256 content digest.
          </p>
          {filteredEvidence.map((ev) => (
            <article
              key={ev.evidence_id}
              className="rounded-lg border border-slate-800 bg-slate-950/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <strong className="font-mono text-xs text-emerald-400">
                  {ev.evidence_id} — {ev.tool_name} ({ev.verification_mode})
                </strong>
                <span className="font-mono text-[11px] text-slate-400">
                  sha256: {ev.sha256_digest.slice(0, 16)}...
                </span>
              </div>
              <p className="mt-1.5 text-sm text-slate-200">{ev.summary}</p>
              {ev.raw_output && (
                <pre className="mt-2 max-h-48 overflow-auto rounded bg-black/70 p-3 text-xs text-slate-300">
                  {ev.raw_output}
                </pre>
              )}
            </article>
          ))}
        </div>
      )}

      {activeTab === "ai" && (
        <div className="space-y-3">
          <p className="text-xs text-purple-300/90">
            AI interpretations are strictly separated from deterministic
            evidence and audited against 5 hallucination/grounding rules.
          </p>
          {aiInterpretations.length === 0 ? (
            <p className="text-sm text-slate-400">
              No AI interpretations recorded for this scan. Trigger a{" "}
              <code>multi_agent</code> scan to generate grounded 13-agent
              analysis.
            </p>
          ) : (
            aiInterpretations.map((ai, idx) => (
              <article
                key={`${ai.agent}-${idx}`}
                className="rounded-lg border border-purple-500/30 bg-slate-950/70 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="text-sm text-purple-300">
                    {ai.agent}
                  </strong>
                  <span className="text-xs text-slate-400">
                    {ai.model_name} | confidence {(ai.confidence * 100).toFixed(0)}%
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-200">{ai.summary}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  Cited Evidence: {ai.cited_evidence_ids.join(", ") || "none"}
                </p>
              </article>
            ))
          )}
        </div>
      )}
    </section>
  );
}
