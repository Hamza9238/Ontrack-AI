"use client";

import { useEffect, useState } from "react";
import { ontrackApi } from "@/lib/api";

interface ParameterSpec {
  key: string;
  label: string;
  param_type: "bool" | "int" | "float" | "string" | "enum" | "list";
  default: unknown;
  description: string;
  min_value?: number | null;
  max_value?: number | null;
  choices?: string[];
  unit?: string;
}

interface DetectedLayerSpec {
  order: number;
  layer: string;
  display_name: string;
  agent: string;
  detected: boolean;
  detection_reason: string;
  parameter_specs: ParameterSpec[];
  effective_parameters: Record<string, unknown>;
}

interface LayerConfigPanelProps {
  projectId: string;
  busy: boolean;
  onRunConfiguredScan: (config: {
    selection_mode: "auto" | "manual";
    selected_layers: string[];
    layer_parameters: Record<string, Record<string, unknown>>;
    all_phases: boolean;
  }) => void;
}

export function LayerConfigPanel({
  projectId,
  busy,
  onRunConfiguredScan,
}: LayerConfigPanelProps) {
  const [layers, setLayers] = useState<DetectedLayerSpec[]>([]);
  const [selectionMode, setSelectionMode] = useState<"auto" | "manual">("auto");
  const [selectedLayers, setSelectedLayers] = useState<string[]>([]);
  const [paramOverrides, setParamOverrides] = useState<
    Record<string, Record<string, unknown>>
  >({});
  const [allPhases, setAllPhases] = useState(false);
  const [expandedLayer, setExpandedLayer] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    ontrackApi
      .detectProjectLayers(projectId, allPhases)
      .then((res) => {
        if (!active) return;
        setLayers(res.layers || []);
        setSelectedLayers(res.detected_layers || []);
      })
      .catch(() => {
        // handled by parent banner if needed
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [projectId, allPhases]);

  function toggleLayer(layerId: string) {
    setSelectedLayers((prev) =>
      prev.includes(layerId)
        ? prev.filter((l) => l !== layerId)
        : [...prev, layerId],
    );
  }

  function updateParam(layerId: string, key: string, value: unknown) {
    setParamOverrides((prev) => ({
      ...prev,
      [layerId]: { ...(prev[layerId] || {}), [key]: value },
    }));
  }

  if (loading) {
    return (
      <section className="rounded-xl border border-slate-700 bg-slate-900/70 p-4 text-xs text-slate-400">
        Auto-detecting engineering layers and testing parameters...
      </section>
    );
  }

  return (
    <section className="rounded-xl border border-slate-700 bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Layer Selection &amp; Adjustable Testing Parameters
          </h2>
          <p className="text-xs text-slate-400">
            Auto-detect layers present in this project or switch to Manual mode
            to choose exact layers and customize per-layer thresholds.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSelectionMode("auto")}
              className={`rounded-md px-3 py-1 font-semibold ${
                selectionMode === "auto"
                  ? "bg-sky-500 text-slate-950"
                  : "text-slate-300"
              }`}
            >
              Auto-Detect
            </button>
            <button
              type="button"
              onClick={() => setSelectionMode("manual")}
              className={`rounded-md px-3 py-1 font-semibold ${
                selectionMode === "manual"
                  ? "bg-sky-500 text-slate-950"
                  : "text-slate-300"
              }`}
            >
              Manual Select
            </button>
          </div>

          <label className="flex items-center gap-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={allPhases}
              onChange={(e) => setAllPhases(e.target.checked)}
            />
            Deep Phases 3–8
          </label>

          <button
            type="button"
            disabled={busy}
            onClick={() =>
              onRunConfiguredScan({
                selection_mode: selectionMode,
                selected_layers: selectedLayers,
                layer_parameters: paramOverrides,
                all_phases: allPhases,
              })
            }
            className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            {busy ? "Running..." : "Run Configured Audit"}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {layers.map((layer) => {
          const isEnabled =
            selectionMode === "auto"
              ? layer.detected
              : selectedLayers.includes(layer.layer);
          const isExpanded = expandedLayer === layer.layer;
          const currentVals = {
            ...layer.effective_parameters,
            ...(paramOverrides[layer.layer] || {}),
          };

          return (
            <div
              key={layer.layer}
              className={`rounded-lg border p-3.5 ${
                isEnabled
                  ? "border-slate-700 bg-slate-950/70"
                  : "border-slate-800/80 bg-slate-950/30 opacity-75"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <label className="flex cursor-pointer items-center gap-2 text-sm font-semibold text-slate-100">
                  <input
                    type="checkbox"
                    checked={isEnabled}
                    disabled={selectionMode === "auto"}
                    onChange={() => toggleLayer(layer.layer)}
                  />
                  <span>
                    {layer.order}. {layer.display_name}
                  </span>
                </label>
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                      layer.detected
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-slate-700/50 text-slate-400"
                    }`}
                  >
                    {layer.detected ? "Detected" : "Not Present"}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedLayer(isExpanded ? null : layer.layer)
                    }
                    className="text-xs text-sky-400 hover:underline"
                  >
                    {isExpanded
                      ? "Hide Params"
                      : `Params (${layer.parameter_specs.length})`}
                  </button>
                </div>
              </div>

              <p className="mt-1 text-xs text-slate-400">
                {layer.detection_reason}
              </p>

              {isExpanded && (
                <div className="mt-3 space-y-2.5 border-t border-slate-800 pt-3">
                  {layer.parameter_specs.map((spec) => {
                    const val = currentVals[spec.key];
                    return (
                      <div key={spec.key} className="space-y-1">
                        {spec.param_type === "bool" ? (
                          <label className="flex items-center gap-2 text-xs font-medium text-slate-200">
                            <input
                              type="checkbox"
                              checked={Boolean(val)}
                              onChange={(e) =>
                                updateParam(
                                  layer.layer,
                                  spec.key,
                                  e.target.checked,
                                )
                              }
                            />
                            {spec.label}
                          </label>
                        ) : spec.param_type === "enum" ? (
                          <div>
                            <label className="block text-xs font-medium text-slate-200">
                              {spec.label}
                            </label>
                            <select
                              value={String(val ?? spec.default)}
                              onChange={(e) =>
                                updateParam(layer.layer, spec.key, e.target.value)
                              }
                              className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                            >
                              {(spec.choices || []).map((c) => (
                                <option key={c} value={c}>
                                  {c}
                                </option>
                              ))}
                            </select>
                          </div>
                        ) : spec.param_type === "int" ||
                          spec.param_type === "float" ? (
                          <div>
                            <label className="block text-xs font-medium text-slate-200">
                              {spec.label}{" "}
                              {spec.unit ? `(${spec.unit})` : ""}
                            </label>
                            <input
                              type="number"
                              step={spec.param_type === "float" ? "0.1" : "1"}
                              min={spec.min_value ?? undefined}
                              max={spec.max_value ?? undefined}
                              value={String(val ?? spec.default)}
                              onChange={(e) =>
                                updateParam(
                                  layer.layer,
                                  spec.key,
                                  spec.param_type === "int"
                                    ? parseInt(e.target.value, 10)
                                    : parseFloat(e.target.value),
                                )
                              }
                              className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                            />
                          </div>
                        ) : (
                          <div>
                            <label className="block text-xs font-medium text-slate-200">
                              {spec.label}
                            </label>
                            <input
                              type="text"
                              value={
                                Array.isArray(val)
                                  ? val.join(", ")
                                  : String(val ?? "")
                              }
                              onChange={(e) =>
                                updateParam(
                                  layer.layer,
                                  spec.key,
                                  spec.param_type === "list"
                                    ? e.target.value
                                        .split(",")
                                        .map((s) => s.trim())
                                        .filter(Boolean)
                                    : e.target.value,
                                )
                              }
                              className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                            />
                          </div>
                        )}
                        <p className="text-[11px] text-slate-500">
                          {spec.description}
                        </p>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
