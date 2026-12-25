"use client";

import { useState } from "react";
import type {
  AIInterpretation,
  EvidenceRecord,
  Finding,
  Severity,
} from "@/types/ontrack";

const SEV_STYLE: Record<Severity, string> = {
  critical: "border-signal-fail/50 bg-signal-fail/15 text-signal-fail",
  high: "border-signal-warn/50 bg-signal-warn/15 text-signal-warn",
  medium: "border-signal-warn/35 bg-signal-warn/10 text-ink-1",
  low: "border-line-strong bg-surface-2 text-ink-2",
  info: "border-line-subtle bg-surface-well text-ink-3",
};

interface FindingsInspectorProps {
  findings: Finding[];
  evidence: EvidenceRecord[];
  aiInterpretations: AIInterpretation[];
  selectedLayer: string | null;
  fixPrompt?: string;
  scanId?: string;
}

export function FindingsInspector({
  findings,
  evidence,
  aiInterpretations,
  selectedLayer,
  fixPrompt,
  scanId,
}: FindingsInspectorProps) {
  const [activeTab, setActiveTab] = useState<
    "findings" | "evidence" | "ai" | "prompt"
  >("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [promptCopied, setPromptCopied] = useState(false);

  const normalizedQuery = query.trim().toLowerCase();
  const filteredFindings = findings.filter((f) => {
    if (selectedLayer && f.layer !== selectedLayer) return false;
    if (severityFilter !== "all" && f.severity !== severityFilter) return false;
    if (
      normalizedQuery &&
      !`${f.rule_id} ${f.title} ${f.description} ${f.layer}`
        .toLowerCase()
        .includes(normalizedQuery)
    ) {
      return false;
    }
    return true;
  });

  const filteredEvidence = selectedLayer
    ? evidence.filter((e) => e.layer === selectedLayer)
    : evidence;

  function copyDigest(id: string, digest: string) {
    navigator.clipboard?.writeText(digest).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  }

  function copyFixPrompt() {
    if (!fixPrompt) return;
    navigator.clipboard?.writeText(fixPrompt).catch(() => {});
    setPromptCopied(true);
    window.setTimeout(() => setPromptCopied(false), 1600);
  }

  function downloadFixPrompt() {
    if (!fixPrompt) return;
    const blob = new Blob([fixPrompt], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `ontrack-fix-prompt-${scanId || "report"}.txt`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <section
      aria-label="Findings, deterministic evidence, and AI interpretations"
      className="rounded-xl border border-line-subtle bg-surface-1 p-5"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-line-subtle pb-4">
        <div
          role="tablist"
          aria-label="Inspection views"
          className="inline-flex flex-wrap gap-1 rounded-lg border border-line-subtle bg-surface-well p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "findings"}
            onClick={() => setActiveTab("findings")}
            className={`btn-tactile rounded-md px-3 py-1.5 text-xs font-semibold tabular-nums ${
              activeTab === "findings"
                ? "bg-ink-1 text-canvas"
                : "text-ink-2 hover:text-ink-1"
            }`}
          >
            Findings ({filteredFindings.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "evidence"}
            onClick={() => setActiveTab("evidence")}
            className={`btn-tactile rounded-md px-3 py-1.5 text-xs font-semibold tabular-nums ${
              activeTab === "evidence"
                ? "bg-signal-pass text-canvas"
                : "text-ink-2 hover:text-ink-1"
            }`}
          >
            Deterministic Evidence ({filteredEvidence.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "ai"}
            onClick={() => setActiveTab("ai")}
            className={`btn-tactile rounded-md px-3 py-1.5 text-xs font-semibold tabular-nums ${
              activeTab === "ai"
                ? "bg-signal-ai text-canvas"
                : "text-ink-2 hover:text-ink-1"
            }`}
          >
            AI Interpretations ({aiInterpretations.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "prompt"}
            onClick={() => setActiveTab("prompt")}
            className={`btn-tactile rounded-md px-3 py-1.5 text-xs font-semibold ${
              activeTab === "prompt"
                ? "bg-ink-1 text-canvas"
                : "text-ink-2 hover:text-ink-1"
            }`}
          >
            AI Fix Prompt (.txt)
          </button>
        </div>

        {activeTab === "findings" && (
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              aria-label="Filter findings"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter rule or text..."
              className="rounded-md border border-line-subtle bg-surface-well px-2.5 py-1.5 text-xs text-ink-1 placeholder:text-ink-3"
            />
            <div className="flex items-center gap-1">
              {(["all", "critical", "high", "medium", "low"] as const).map(
                (sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`btn-tactile rounded-md border px-2 py-1 font-mono text-[11px] uppercase ${
                      severityFilter === sev
                        ? "border-ink-1 bg-surface-2 text-ink-1"
                        : "border-line-subtle bg-surface-well text-ink-3 hover:text-ink-1"
                    }`}
                  >
                    {sev}
                  </button>
                ),
              )}
            </div>
          </div>
        )}
      </div>

      {activeTab === "findings" && (
        <div key="tab-findings" className="animate-panel-reveal space-y-3">
          {filteredFindings.length === 0 ? (
            <p className="rounded-lg border border-dashed border-line-subtle py-8 text-center text-xs text-ink-3">
              No findings match the current layer and severity filters.
            </p>
          ) : (
            filteredFindings.map((f) => (
              <article
                key={f.finding_id}
                className="rounded-lg border border-line-subtle bg-surface-well p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${SEV_STYLE[f.severity]}`}
                  >
                    {f.severity}
                  </span>
                  <span className="font-mono text-xs font-semibold text-ink-1">
                    {f.rule_id}
                  </span>
                  <h3 className="font-display text-sm font-semibold text-ink-1">
                    {f.title}
                  </h3>
                  <span className="ml-auto font-mono text-[11px] text-ink-3">
                    {f.layer}
                  </span>
                </div>

                <p className="mt-2 text-xs leading-relaxed text-ink-2">
                  {f.description}
                </p>

                <div className="mt-3 rounded-md border border-signal-pass/20 bg-signal-pass/5 px-3 py-2 text-xs text-ink-2">
                  <span className="font-semibold text-signal-pass">
                    Recommended Fix:{" "}
                  </span>
                  {f.recommendation}
                </div>

                {f.evidence_ids.length > 0 && (
                  <p className="mt-2 font-mono text-[11px] text-ink-3">
                    Backed by Evidence: {f.evidence_ids.join(", ")}
                  </p>
                )}
              </article>
            ))
          )}
        </div>
      )}

      {activeTab === "evidence" && (
        <div key="tab-evidence" className="animate-panel-reveal space-y-3">
          <div className="rounded-lg border border-signal-pass/30 bg-signal-pass/10 px-3.5 py-2.5 text-xs text-ink-1">
            <strong className="text-signal-pass">Deterministic Evidence Store:</strong>{" "}
            Raw tool outputs stored strictly separate from AI commentary and
            sealed with SHA-256 content digests.
          </div>
          {filteredEvidence.map((ev) => (
            <article
              key={ev.evidence_id}
              className="rounded-lg border border-line-subtle bg-surface-well p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                  <span className="font-semibold text-signal-pass">
                    {ev.evidence_id}
                  </span>
                  <span className="text-ink-2">{ev.tool_name}</span>
                  <span className="rounded border border-line-subtle bg-surface-2 px-1.5 py-0.5 text-[10px] text-ink-3">
                    {ev.verification_mode}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => copyDigest(ev.evidence_id, ev.sha256_digest)}
                  className="btn-tactile rounded border border-line-subtle bg-surface-2 px-2 py-0.5 font-mono text-[10px] text-ink-3 hover:border-line-strong hover:text-ink-1"
                >
                  {copiedId === ev.evidence_id
                    ? "Copied SHA-256"
                    : `sha256:${ev.sha256_digest.slice(0, 14)}`}
                </button>
              </div>
              <p className="mt-2 text-xs text-ink-2">{ev.summary}</p>
              {ev.raw_output && (
                <pre className="mt-2.5 max-h-52 overflow-auto rounded-md border border-line-subtle bg-canvas p-3 font-mono text-[11px] leading-relaxed text-ink-2">
                  {ev.raw_output}
                </pre>
              )}
            </article>
          ))}
        </div>
      )}

      {activeTab === "ai" && (
        <div key="tab-ai" className="animate-panel-reveal space-y-3">
          <div className="rounded-lg border border-signal-ai/30 bg-signal-ai/10 px-3.5 py-2.5 text-xs text-ink-1">
            <strong className="text-signal-ai">AI Commentary Channel:</strong>{" "}
            Interpretations generated by specialized agents, audited against 5
            hallucination and grounding rules and never mixed into raw tool
            evidence.
          </div>
          {aiInterpretations.length === 0 ? (
            <p className="rounded-lg border border-dashed border-line-subtle py-8 text-center text-xs text-ink-3">
              No AI interpretations recorded for this deterministic scan. Run a{" "}
              <code className="font-mono text-ink-1">13-Agent LangGraph</code>{" "}
              audit to generate grounded commentary.
            </p>
          ) : (
            aiInterpretations.map((ai, idx) => (
              <article
                key={`${ai.agent}-${idx}`}
                className="rounded-lg border border-signal-ai/30 bg-surface-well p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="font-display text-sm font-semibold text-signal-ai">
                    {ai.agent}
                  </strong>
                  <span className="font-mono text-[11px] tabular-nums text-ink-3">
                    {ai.model_name} · {(ai.confidence * 100).toFixed(0)}% conf
                  </span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-ink-2">
                  {ai.summary}
                </p>
                <p className="mt-2 font-mono text-[11px] text-ink-3">
                  Cited Evidence: {ai.cited_evidence_ids.join(", ") || "none"}
                </p>
              </article>
            ))
          )}
        </div>
      )}

      {activeTab === "prompt" && (
        <div key="tab-prompt" className="animate-panel-reveal space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line-subtle bg-surface-well px-3.5 py-2.5">
            <p className="text-xs text-ink-2">
              Plain-text 14-layer diagnosis &amp; copy-ready AI agent fix prompt
              (<code className="font-mono text-ink-1">ontrack-fix-prompt-{scanId || "report"}.txt</code>).
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={!fixPrompt}
                onClick={copyFixPrompt}
                className="btn-tactile rounded-md border border-line-strong bg-surface-2 px-3 py-1.5 text-xs font-semibold text-ink-1 hover:border-ink-2 disabled:opacity-50"
              >
                {promptCopied ? "Copied!" : "Copy AI Prompt"}
              </button>
              <button
                type="button"
                disabled={!fixPrompt}
                onClick={downloadFixPrompt}
                className="btn-tactile rounded-md bg-signal-pass px-3 py-1.5 text-xs font-semibold text-canvas hover:opacity-90 disabled:opacity-50"
              >
                Download .txt
              </button>
            </div>
          </div>
          <pre className="max-h-[34rem] overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line-subtle bg-canvas p-4 font-mono text-[11px] leading-relaxed text-ink-2">
            {fixPrompt || "Fix prompt is not available for this scan yet."}
          </pre>
        </div>
      )}
    </section>
  );
}
