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
      .catch(() => {})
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

  function resetLayerParams(layerId: string) {
    setParamOverrides((prev) => {
      const next = { ...prev };
      delete next[layerId];
      return next;
    });
  }

  const activeCount =
    selectionMode === "auto"
      ? layers.filter((l) => l.detected).length
      : selectedLayers.length;

  const customParamCount = Object.values(paramOverrides).reduce(
    (sum, obj) => sum + Object.keys(obj).length,
    0,
  );

  if (loading) {
    return (
      <section
        aria-busy="true"
        className="space-y-3 rounded-xl border border-line-subtle bg-surface-1 p-5"
      >
        <div className="h-5 w-64 rounded skeleton-bar" />
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="h-16 rounded-lg skeleton-bar" />
          <div className="h-16 rounded-lg skeleton-bar" />
        </div>
      </section>
    );
  }

  return (
    <section
      aria-label="Layer selection and testing parameters"
      className="space-y-4 rounded-xl border border-line-subtle bg-surface-1 p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line-subtle pb-4">
        <div>
          <h2 className="font-display text-base font-semibold text-ink-1">
            Layer Scope &amp; Testing Parameters
          </h2>
          <p className="mt-0.5 text-xs text-ink-2">
            Auto-detect present layers or switch to Manual mode to pick specific
            layers and tune thresholds before running an audit.
          </p>
          <div className="mt-2 flex flex-wrap gap-3 font-mono text-[11px] tabular-nums text-ink-3">
            <span>{activeCount}/14 layers active</span>
            {customParamCount > 0 && (
              <span className="text-signal-warn">
                {customParamCount} custom override
                {customParamCount === 1 ? "" : "s"}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            role="radiogroup"
            aria-label="Layer selection mode"
            className="flex rounded-lg border border-line-subtle bg-surface-well p-0.5 text-xs"
          >
            <button
              type="button"
              role="radio"
              aria-checked={selectionMode === "auto"}
              onClick={() => setSelectionMode("auto")}
              className={`btn-tactile rounded-md px-3 py-1.5 font-semibold ${
                selectionMode === "auto"
                  ? "bg-ink-1 text-canvas"
                  : "text-ink-2 hover:text-ink-1"
              }`}
            >
              Auto-Detect
            </button>
            <button
              type="button"
              role="radio"
              aria-checked={selectionMode === "manual"}
              onClick={() => setSelectionMode("manual")}
              className={`btn-tactile rounded-md px-3 py-1.5 font-semibold ${
                selectionMode === "manual"
                  ? "bg-ink-1 text-canvas"
                  : "text-ink-2 hover:text-ink-1"
              }`}
            >
              Manual Select
            </button>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={allPhases}
            onClick={() => setAllPhases((v) => !v)}
            className="btn-tactile flex items-center gap-2 rounded-lg border border-line-subtle bg-surface-2 px-3 py-1.5 text-xs font-medium text-ink-2 hover:border-line-strong hover:text-ink-1"
          >
            <span
              aria-hidden="true"
              className={`inline-flex h-4 w-7 items-center rounded-full p-0.5 transition-colors duration-150 ${
                allPhases ? "bg-signal-pass" : "bg-line-strong"
              }`}
            >
              <span
                className={`h-3 w-3 rounded-full bg-canvas transition-transform duration-150 ease-out-expo ${
                  allPhases ? "translate-x-3" : "translate-x-0"
                }`}
              />
            </span>
            Deep Phases 3–8
          </button>

          <button
            type="button"
            disabled={busy || (selectionMode === "manual" && selectedLayers.length === 0)}
            onClick={() =>
              onRunConfiguredScan({
                selection_mode: selectionMode,
                selected_layers: selectedLayers,
                layer_parameters: paramOverrides,
                all_phases: allPhases,
              })
            }
            className="btn-tactile rounded-lg bg-ink-1 px-4 py-1.5 text-xs font-semibold text-canvas hover:opacity-90 disabled:opacity-45"
          >
            {busy ? "Running Audit..." : "Run Configured Audit"}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
        {layers.map((layer) => {
          const isEnabled =
            selectionMode === "auto"
              ? layer.detected
              : selectedLayers.includes(layer.layer);
          const isExpanded = expandedLayer === layer.layer;
          const layerOverrides = paramOverrides[layer.layer] || {};
          const overrideCount = Object.keys(layerOverrides).length;
          const currentVals = {
            ...layer.effective_parameters,
            ...layerOverrides,
          };

          return (
            <div
              key={layer.layer}
              className={`rounded-lg border p-3.5 transition-colors duration-150 ${
                isEnabled
                  ? "border-line-subtle bg-surface-well/90"
                  : "border-line-subtle/60 bg-surface-well/40 opacity-70"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2.5">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={isEnabled}
                    aria-label={`Toggle ${layer.display_name}`}
                    disabled={selectionMode === "auto"}
                    onClick={() => toggleLayer(layer.layer)}
                    className={`inline-flex h-4 w-7 shrink-0 items-center rounded-full p-0.5 transition-colors duration-150 disabled:cursor-default ${
                      isEnabled ? "bg-signal-pass" : "bg-line-strong"
                    }`}
                  >
                    <span
                      className={`h-3 w-3 rounded-full bg-canvas transition-transform duration-150 ease-out-expo ${
                        isEnabled ? "translate-x-3" : "translate-x-0"
                      }`}
                    />
                  </button>
                  <span className="font-mono text-[11px] tabular-nums text-ink-3">
                    {String(layer.order).padStart(2, "0")}
                  </span>
                  <span className="truncate text-sm font-semibold text-ink-1">
                    {layer.display_name}
                  </span>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <span
                    className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      layer.detected
                        ? "border-signal-pass/35 bg-signal-pass/10 text-signal-pass"
                        : "border-line-subtle bg-surface-2 text-ink-3"
                    }`}
                  >
                    {layer.detected ? "DETECTED" : "ABSENT"}
                  </span>
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onClick={() =>
                      setExpandedLayer(isExpanded ? null : layer.layer)
                    }
                    className="btn-tactile rounded-md border border-line-subtle bg-surface-2 px-2 py-1 font-mono text-[11px] text-ink-2 hover:border-line-strong hover:text-ink-1"
                  >
                    {isExpanded
                      ? "Close"
                      : overrideCount > 0
                        ? `Params (${overrideCount} edited)`
                        : `Params (${layer.parameter_specs.length})`}
                  </button>
                </div>
              </div>

              <p className="mt-1.5 text-xs text-ink-3">{layer.detection_reason}</p>

              {isExpanded && (
                <div className="animate-panel-reveal mt-3 space-y-3 border-t border-line-subtle pt-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-ink-3">
                      Testable Parameters
                    </span>
                    {overrideCount > 0 && (
                      <button
                        type="button"
                        onClick={() => resetLayerParams(layer.layer)}
                        className="font-mono text-[11px] text-signal-warn hover:underline"
                      >
                        Reset defaults
                      </button>
                    )}
                  </div>

                  {layer.parameter_specs.map((spec) => {
                    const val = currentVals[spec.key];
                    const isModified = spec.key in layerOverrides;
                    return (
                      <div
                        key={spec.key}
                        className="rounded-md border border-line-subtle/80 bg-surface-1 p-2.5"
                      >
                        {spec.param_type === "bool" ? (
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-ink-1">
                              {spec.label}
                              {isModified && (
                                <span className="ml-1.5 font-mono text-[10px] text-signal-warn">
                                  *edited
                                </span>
                              )}
                            </span>
                            <button
                              type="button"
                              role="switch"
                              aria-checked={Boolean(val)}
                              onClick={() =>
                                updateParam(layer.layer, spec.key, !Boolean(val))
                              }
                              className={`inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors duration-150 ${
                                Boolean(val) ? "bg-signal-pass" : "bg-line-strong"
                              }`}
                            >
                              <span
                                className={`h-4 w-4 rounded-full bg-canvas transition-transform duration-150 ease-out-expo ${
                                  Boolean(val) ? "translate-x-4" : "translate-x-0"
                                }`}
                              />
                            </button>
                          </div>
                        ) : spec.param_type === "enum" ? (
                          <div>
                            <label className="block text-xs font-medium text-ink-1">
                              {spec.label}
                            </label>
                            <select
                              value={String(val ?? spec.default)}
                              onChange={(e) =>
                                updateParam(layer.layer, spec.key, e.target.value)
                              }
                              className="mt-1.5 w-full rounded border border-line-subtle bg-surface-well px-2.5 py-1.5 font-mono text-xs text-ink-1"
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
                            <div className="flex items-center justify-between text-xs">
                              <label className="font-medium text-ink-1">
                                {spec.label}
                              </label>
                              <span className="font-mono text-[11px] tabular-nums text-ink-3">
                                {spec.min_value != null && spec.max_value != null
                                  ? `${spec.min_value}–${spec.max_value}`
                                  : ""}{" "}
                                {spec.unit || ""}
                              </span>
                            </div>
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
                              className="mt-1.5 w-full rounded border border-line-subtle bg-surface-well px-2.5 py-1.5 font-mono text-xs tabular-nums text-ink-1"
                            />
                          </div>
                        ) : (
                          <div>
                            <label className="block text-xs font-medium text-ink-1">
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
                              className="mt-1.5 w-full rounded border border-line-subtle bg-surface-well px-2.5 py-1.5 font-mono text-xs text-ink-1"
                            />
                          </div>
                        )}
                        <p className="mt-1.5 text-[11px] leading-snug text-ink-3">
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
