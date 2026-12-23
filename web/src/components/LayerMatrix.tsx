"use client";

import type { LayerResult, LayerStatus } from "@/types/ontrack";

const STATUS_BADGE: Record<LayerStatus, string> = {
  PASS: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
  FAIL: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  PARTIAL: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  NOT_TESTED: "bg-slate-500/20 text-slate-300 border-slate-500/40",
  NOT_APPLICABLE: "bg-slate-700/30 text-slate-400 border-slate-600/40",
  INCONCLUSIVE: "bg-purple-500/20 text-purple-300 border-purple-500/40",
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
    <section aria-label="14 Engineering Layers Matrix">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-100">
          14 Engineering Layers — Honest Verification Status
        </h2>
        {selectedLayer && (
          <button
            type="button"
            onClick={() => onSelectLayer(null)}
            className="text-xs text-sky-400 hover:underline"
          >
            Clear layer filter
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {layers.map((layer) => {
          const isSelected = selectedLayer === layer.layer;
          return (
            <button
              key={layer.layer}
              type="button"
              onClick={() =>
                onSelectLayer(isSelected ? null : layer.layer)
              }
              className={`rounded-xl border p-4 text-left transition ${
                isSelected
                  ? "border-sky-400 bg-slate-800/90"
                  : "border-slate-700 bg-slate-900/70 hover:border-slate-500"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-semibold text-slate-100">
                    {layer.display_name}
                  </div>
                  <div className="text-xs text-slate-400">
                    Agent: {layer.agent}
                  </div>
                </div>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${STATUS_BADGE[layer.status]}`}
                >
                  {layer.status}
                </span>
              </div>

              <p className="mt-2 line-clamp-2 text-xs text-slate-300">
                {layer.status_reason}
              </p>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                <span>
                  Verified: {layer.verified_modes.join(", ") || "none"}
                </span>
                <span className="font-medium text-slate-200">
                  {layer.finding_count} finding(s)
                </span>
              </div>
              {layer.unverified_modes.length > 0 && (
                <div className="mt-1 text-[11px] text-amber-300/80">
                  Unverified: {layer.unverified_modes.join(", ")}
                </div>
              )}
            </button>
          );
        })}
      </div>
    </section>
  );
}
