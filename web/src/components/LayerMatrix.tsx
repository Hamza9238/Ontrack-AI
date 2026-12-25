"use client";

import type { LayerResult, LayerStatus } from "@/types/ontrack";

const STATUS_STYLE: Record<
  LayerStatus,
  { badge: string; rail: string; dot: string }
> = {
  PASS: {
    badge: "border-signal-pass/40 bg-signal-pass/15 text-signal-pass",
    rail: "bg-signal-pass",
    dot: "bg-signal-pass",
  },
  FAIL: {
    badge: "border-signal-fail/40 bg-signal-fail/15 text-signal-fail",
    rail: "bg-signal-fail",
    dot: "bg-signal-fail",
  },
  PARTIAL: {
    badge: "border-signal-warn/40 bg-signal-warn/15 text-signal-warn",
    rail: "bg-signal-warn",
    dot: "bg-signal-warn",
  },
  NOT_TESTED: {
    badge: "border-line-strong bg-surface-2 text-ink-2",
    rail: "bg-signal-info/60",
    dot: "bg-signal-info",
  },
  NOT_APPLICABLE: {
    badge: "border-line-subtle bg-surface-well text-ink-3",
    rail: "bg-line-strong",
    dot: "bg-line-strong",
  },
  INCONCLUSIVE: {
    badge: "border-signal-ai/40 bg-signal-ai/15 text-signal-ai",
    rail: "bg-signal-ai",
    dot: "bg-signal-ai",
  },
};

interface LayerMatrixProps {
  layers: LayerResult[];
  selectedLayer: string | null;
  onSelectLayer: (layer: string | null) => void;
}

export function LayerMatrix({
  layers,
  selectedLayer,
  onSelectLayer,
}: LayerMatrixProps) {
  return (
    <section
      aria-label="14 Engineering Layers Verification Matrix"
      className="space-y-4"
    >
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h2 className="font-display text-lg font-semibold text-ink-1">
            14-Layer Verification Telemetry
          </h2>
          <p className="text-xs text-ink-3">
            Select any segment or card to filter findings and deterministic
            evidence to that layer.
          </p>
        </div>
        {selectedLayer && (
          <button
            type="button"
            onClick={() => onSelectLayer(null)}
            className="btn-tactile rounded-md border border-line-strong bg-surface-2 px-2.5 py-1 font-mono text-xs text-ink-1 hover:border-ink-2"
          >
            Clear filter ({selectedLayer})
          </button>
        )}
      </div>

      {/* Signature 14-Layer Readiness Telemetry Rail */}
      <div className="rounded-xl border border-line-subtle bg-surface-1 p-3.5">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-ink-3">
          <span>TELEMETRY RAIL · L01–L14</span>
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-signal-pass" /> PASS
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-signal-fail" /> FAIL
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-signal-warn" /> PARTIAL
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-signal-info/60" />{" "}
              UNVERIFIED
            </span>
          </div>
        </div>
        <div className="grid grid-cols-7 gap-1.5 sm:grid-cols-14">
          {layers.map((layer, index) => {
            const st = STATUS_STYLE[layer.status];
            const isSelected = selectedLayer === layer.layer;
            return (
              <button
                key={layer.layer}
                type="button"
                title={`${String(index + 1).padStart(2, "0")}. ${layer.display_name} — ${layer.status} (${layer.finding_count} finding(s))`}
                aria-pressed={isSelected}
                onClick={() =>
                  onSelectLayer(isSelected ? null : layer.layer)
                }
                className={`btn-tactile flex flex-col items-center gap-1.5 rounded-md border px-1.5 py-2 ${
                  isSelected
                    ? "border-ink-1 bg-surface-2"
                    : "border-line-subtle bg-surface-well hover:border-line-strong"
                }`}
              >
                <span className={`h-2 w-full rounded-sm ${st.rail}`} />
                <span className="font-mono text-[10px] font-medium tabular-nums text-ink-2">
                  {String(index + 1).padStart(2, "0")}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Detailed 14-Layer Cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {layers.map((layer, index) => {
          const isSelected = selectedLayer === layer.layer;
          const st = STATUS_STYLE[layer.status];
          return (
            <button
              key={layer.layer}
              type="button"
              aria-pressed={isSelected}
              onClick={() =>
                onSelectLayer(isSelected ? null : layer.layer)
              }
              style={{ animationDelay: `${Math.min(index * 16, 200)}ms` }}
              className={`animate-panel-reveal card-interactive rounded-xl border p-4 text-left ${
                isSelected
                  ? "border-ink-1 bg-surface-2"
                  : "border-line-subtle bg-surface-1"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] tabular-nums text-ink-3">
                      {String(index + 1).padStart(2, "0")}
                    </span>
                    <span className="truncate font-display text-sm font-semibold text-ink-1">
                      {layer.display_name}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-ink-3">
                    {layer.agent}
                  </div>
                </div>
                <span
                  className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${st.badge}`}
                >
                  {layer.status}
                </span>
              </div>

              <p className="mt-2.5 line-clamp-2 text-xs leading-relaxed text-ink-2">
                {layer.status_reason}
              </p>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line-subtle pt-2.5 font-mono text-[11px]">
                <span className="truncate text-ink-3">
                  Verified: {layer.verified_modes.join(", ") || "none"}
                </span>
                <span
                  className={`shrink-0 font-semibold tabular-nums ${
                    layer.finding_count > 0 ? "text-signal-fail" : "text-ink-2"
                  }`}
                >
                  {layer.finding_count} finding
                  {layer.finding_count === 1 ? "" : "s"}
                </span>
              </div>
              {layer.unverified_modes.length > 0 && (
                <div className="mt-1 truncate font-mono text-[10px] text-signal-warn/90">
                  Gap: {layer.unverified_modes.join(", ")}
                </div>
              )}
            </button>
          );
        })}
      </div>
    </section>
  );
}
