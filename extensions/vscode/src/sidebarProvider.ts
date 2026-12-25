import * as vscode from "vscode";
import type { OnTrackLspClient } from "./extension";

interface WebviewCommandMessage {
  type: "detect" | "runAudit" | "planRemediation" | "exportPrompt";
  selectionMode?: "auto" | "manual";
  selectedLayers?: string[];
  layerParameters?: Record<string, Record<string, unknown>>;
  allPhases?: boolean;
}

export class OnTrackSidebarProvider implements vscode.WebviewViewProvider {
  private view?: vscode.WebviewView;

  constructor(
    private readonly lsp: OnTrackLspClient,
    private readonly workspaceRoot: string,
    private readonly onVerdictUpdate: (verdict: string, findingsTotal: number) => void,
  ) {}

  public resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    webviewView.webview.options = { enableScripts: true };
    webviewView.webview.html = this.getHtml();

    webviewView.webview.onDidReceiveMessage(async (msg: WebviewCommandMessage) => {
      try {
        if (msg.type === "detect") {
          await this.triggerDetect();
        } else if (msg.type === "runAudit") {
          await this.triggerRunAudit({
            selectionMode: msg.selectionMode ?? "auto",
            selectedLayers: msg.selectedLayers ?? [],
            layerParameters: msg.layerParameters ?? {},
            allPhases: Boolean(msg.allPhases),
          });
        } else if (msg.type === "planRemediation") {
          await this.triggerPlanRemediation();
        } else if (msg.type === "exportPrompt") {
          await this.triggerExportPrompt();
        }
      } catch (err) {
        this.view?.webview.postMessage({ type: "error", message: String(err) });
      }
    });

    void this.triggerDetect();
  }

  public async triggerDetect(): Promise<void> {
    const detected = await this.lsp.executeCommand("ontrack.detectLayers", [
      { target: this.workspaceRoot },
    ]);
    this.view?.webview.postMessage({ type: "detected", payload: detected });
  }

  public async triggerRunAudit(config?: Record<string, unknown>): Promise<void> {
    const report = (await this.lsp.executeCommand<{
      release_decision?: { verdict?: string };
      findings?: unknown[];
    }>("ontrack.runAudit", config ? [config] : [])) || {};
    const verdict = report.release_decision?.verdict || "UNKNOWN";
    const total = report.findings?.length ?? 0;
    this.onVerdictUpdate(verdict, total);
    this.view?.webview.postMessage({ type: "auditResult", payload: report });
  }

  public async triggerPlanRemediation(): Promise<void> {
    const plan = await this.lsp.executeCommand("ontrack.planRemediation", [
      { target: this.workspaceRoot },
    ]);
    this.view?.webview.postMessage({ type: "remediationPlan", payload: plan });
  }

  public async triggerExportPrompt(): Promise<void> {
    const result = await this.lsp.executeCommand("ontrack.exportFixPrompt", [
      { target: this.workspaceRoot, saveToWorkspace: true },
    ]);
    this.view?.webview.postMessage({ type: "promptExported", payload: result });
  }

  private getHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>OnTrack AI — 14-Layer Verification &amp; Parameters</title>
  <style>
    :root {
      --ease-out-expo: cubic-bezier(0.23, 1, 0.32, 1);
      --signal-pass: #34d399;
      --signal-fail: #f43f5e;
      --signal-warn: #f59e0b;
      --signal-info: #94a3b8;
    }
    * { box-sizing: border-box; }
    body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 10px; font-size: 12px; margin: 0; }
    h3 { margin: 0 0 4px; font-size: 13px; text-wrap: balance; letter-spacing: -0.015em; }
    .mono { font-family: var(--vscode-editor-font-family, monospace); font-variant-numeric: tabular-nums; }
    .row { display: flex; gap: 6px; margin-bottom: 8px; flex-wrap: wrap; align-items: center; }

    button {
      background: var(--vscode-button-background); color: var(--vscode-button-foreground);
      border: 1px solid transparent; padding: 5px 9px; border-radius: 5px; cursor: pointer;
      font-weight: 600; font-size: 11px;
      transition: transform 110ms var(--ease-out-expo), opacity 150ms var(--ease-out-expo);
    }
    button:active:not(:disabled) { transform: scale(0.97); }
    button.secondary {
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
      border-color: var(--vscode-panel-border);
    }

    .segmented {
      display: inline-flex; width: 100%; padding: 2px; border-radius: 6px;
      border: 1px solid var(--vscode-panel-border);
      background: var(--vscode-editor-background);
      margin-bottom: 8px;
    }
    .segmented button { flex: 1; background: transparent; color: var(--vscode-descriptionForeground); padding: 4px 6px; }
    .segmented button.active { background: var(--vscode-button-background); color: var(--vscode-button-foreground); }

    /* Compact 14-Layer Telemetry Rail */
    .rail { display: grid; grid-template-columns: repeat(7, minmax(0, 1fr)); gap: 4px; margin-bottom: 10px; }
    .rail-item {
      display: flex; flex-direction: column; align-items: center; gap: 3px;
      padding: 4px 2px; border-radius: 4px;
      border: 1px solid var(--vscode-panel-border);
      background: var(--vscode-editor-background);
    }
    .rail-bar { width: 100%; height: 4px; border-radius: 2px; }
    .r-PASS, .r-DETECTED { background: var(--signal-pass); }
    .r-FAIL { background: var(--signal-fail); }
    .r-PARTIAL { background: var(--signal-warn); }
    .r-NOT_TESTED, .r-NOT_APPLICABLE, .r-ABSENT { background: var(--signal-info); opacity: 0.45; }

    .layer-card {
      border: 1px solid var(--vscode-panel-border); border-radius: 7px;
      padding: 8px; margin-bottom: 7px;
      background: var(--vscode-sideBarSectionHeader-background, transparent);
      transition: border-color 150ms var(--ease-out-expo);
    }
    .badge {
      padding: 1px 6px; border-radius: 999px; font-size: 9.5px; font-weight: 700;
      text-transform: uppercase; font-family: var(--vscode-editor-font-family, monospace);
    }
    .b-PASS, .b-READY { background: rgba(52,211,153,0.18); color: var(--signal-pass); }
    .b-FAIL, .b-BLOCKED { background: rgba(244,63,94,0.18); color: var(--signal-fail); }
    .b-PARTIAL, .b-CONDITIONAL { background: rgba(245,158,11,0.18); color: var(--signal-warn); }
    .b-NOT_TESTED, .b-NOT_APPLICABLE, .b-NEEDS_VERIFICATION { background: rgba(148,163,184,0.18); color: var(--signal-info); }

    .switch-btn {
      width: 28px; height: 16px; padding: 2px; border-radius: 999px;
      background: var(--vscode-panel-border); border: none;
      display: inline-flex; align-items: center; flex-shrink: 0;
    }
    .switch-btn[aria-checked="true"] { background: var(--signal-pass); }
    .switch-knob {
      width: 12px; height: 12px; border-radius: 999px; background: #090a0d;
      transition: transform 150ms var(--ease-out-expo);
    }
    .switch-btn[aria-checked="true"] .switch-knob { transform: translateX(12px); }

    .param-box { margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--vscode-panel-border); display: grid; gap: 6px; }
    .param-item { display: flex; flex-direction: column; gap: 2px; }
    .param-desc { color: var(--vscode-descriptionForeground); font-size: 11px; line-height: 1.35; }
    input[type="text"], input[type="number"], select {
      background: var(--vscode-input-background); color: var(--vscode-input-foreground);
      border: 1px solid var(--vscode-input-border); padding: 4px 6px; border-radius: 4px; font-size: 11px;
    }
    pre {
      background: var(--vscode-editor-background); padding: 6px; border-radius: 5px;
      overflow-x: auto; font-size: 10.5px; line-height: 1.45;
      border: 1px solid var(--vscode-panel-border);
    }
    .d-add { color: var(--signal-pass); display: block; }
    .d-del { color: var(--signal-fail); display: block; }
    .d-hunk { color: var(--signal-warn); display: block; }
    summary { cursor: pointer; font-weight: 600; font-size: 11px; margin-top: 4px; }

    @keyframes fadeUp {
      from { opacity: 0; transform: translateY(3px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .reveal { animation: fadeUp 180ms var(--ease-out-expo) both; }
    @media (prefers-reduced-motion: reduce) {
      .reveal { animation: none; }
      button:active { transform: none; }
    }
  </style>
</head>
<body>
  <h3>OnTrack AI™ · 14 Layers</h3>
  <div class="param-desc" style="margin-bottom:8px;">Auto-detect workspace layers or switch to Manual mode and tune per-layer testing parameters.</div>

  <div class="segmented" role="radiogroup" aria-label="Layer selection mode">
    <button id="mode-auto" type="button" class="active">Auto-Detect</button>
    <button id="mode-manual" type="button">Manual Select</button>
  </div>

  <div class="row" style="justify-content:space-between;">
    <label style="display:flex;align-items:center;gap:5px;cursor:pointer;">
      <input id="all-phases" type="checkbox" /> Deep Phases 3–8
    </label>
    <span id="active-summary" class="mono param-desc"></span>
  </div>

  <div class="row">
    <button id="btn-run" type="button" style="flex:1;">Run Audit</button>
    <button id="btn-detect" type="button" class="secondary">Re-Detect</button>
    <button id="btn-rem" type="button" class="secondary">Diffs</button>
    <button id="btn-prompt" type="button" class="secondary">Prompt .txt</button>
  </div>

  <div id="verdict-banner" style="margin-bottom:8px;"></div>
  <div id="rail-container" class="rail"></div>
  <div id="layers-container" class="param-desc">Detecting workspace layers...</div>
  <div id="rem-container"></div>

  <script>
    const vscode = acquireVsCodeApi();
    let mode = "auto";
    let detectedLayers = [];
    let selectedSet = new Set();
    let paramOverrides = {};
    let lastStatuses = {};

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }

    function fmtDiff(txt) {
      return String(txt || "").split("\\n").map((ln) => {
        if (ln.startsWith("@@")) return '<span class="d-hunk">' + esc(ln) + '</span>';
        if (ln.startsWith("+") && !ln.startsWith("+++")) return '<span class="d-add">' + esc(ln) + '</span>';
        if (ln.startsWith("-") && !ln.startsWith("---")) return '<span class="d-del">' + esc(ln) + '</span>';
        return '<span>' + esc(ln || " ") + '</span>\\n';
      }).join("");
    }

    function renderLayers() {
      document.getElementById("mode-auto").classList.toggle("active", mode === "auto");
      document.getElementById("mode-manual").classList.toggle("active", mode === "manual");

      const activeCnt = mode === "auto"
        ? detectedLayers.filter((l) => l.detected).length
        : selectedSet.size;
      document.getElementById("active-summary").textContent = activeCnt + "/14 active";

      document.getElementById("rail-container").innerHTML = detectedLayers.map((l) => {
        const st = lastStatuses[l.layer] || (l.detected ? "DETECTED" : "ABSENT");
        return '<div class="rail-item" title="' + esc(l.display_name + " — " + st) + '">' +
          '<span class="rail-bar r-' + esc(st) + '"></span>' +
          '<span class="mono" style="font-size:9px;">' + String(l.order).padStart(2, "0") + '</span>' +
        '</div>';
      }).join("");

      const root = document.getElementById("layers-container");
      root.innerHTML = detectedLayers.map((l) => {
        const checked = mode === "auto" ? l.detected : selectedSet.has(l.layer);
        const st = lastStatuses[l.layer] || (l.detected ? "DETECTED" : "ABSENT");
        const stClass = lastStatuses[l.layer] ? "b-" + lastStatuses[l.layer] : (l.detected ? "b-PASS" : "b-NOT_APPLICABLE");
        const curParams = Object.assign({}, l.effective_parameters, paramOverrides[l.layer] || {});
        const edited = Object.keys(paramOverrides[l.layer] || {}).length;

        const paramControls = (l.parameter_specs || []).map((p) => {
          const val = curParams[p.key];
          let inputHtml = "";
          if (p.param_type === "bool") {
            inputHtml = '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;"><span>' + esc(p.label) + '</span><button type="button" class="switch-btn" role="switch" aria-checked="' + (val ? "true" : "false") + '" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="bool"><span class="switch-knob"></span></button></div>';
          } else if (p.param_type === "enum") {
            const opts = (p.choices || []).map((c) => '<option value="' + esc(c) + '" ' + (String(val) === c ? "selected" : "") + '>' + esc(c) + '</option>').join("");
            inputHtml = '<label>' + esc(p.label) + '</label><select class="mono" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="enum">' + opts + '</select>';
          } else if (p.param_type === "int" || p.param_type === "float") {
            const step = p.param_type === "float" ? "0.1" : "1";
            inputHtml = '<label>' + esc(p.label) + (p.unit ? " (" + esc(p.unit) + ")" : "") + '</label><input class="mono" type="number" step="' + step + '" value="' + esc(val) + '" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="' + esc(p.param_type) + '" />';
          } else {
            const strVal = Array.isArray(val) ? val.join(", ") : String(val ?? "");
            inputHtml = '<label>' + esc(p.label) + '</label><input class="mono" type="text" value="' + esc(strVal) + '" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="' + esc(p.param_type) + '" />';
          }
          return '<div class="param-item">' + inputHtml + '<div class="param-desc">' + esc(p.description) + '</div></div>';
        }).join("");

        return '<div class="layer-card" style="opacity:' + (checked ? "1" : "0.65") + ';">' +
          '<div class="row" style="justify-content:space-between;margin-bottom:3px;">' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
              '<button type="button" class="switch-btn" role="switch" aria-checked="' + (checked ? "true" : "false") + '" ' + (mode === "auto" ? "disabled" : "") + ' data-select-layer="' + esc(l.layer) + '"><span class="switch-knob"></span></button>' +
              '<span class="mono param-desc">' + String(l.order).padStart(2, "0") + '</span>' +
              '<strong>' + esc(l.display_name) + '</strong>' +
            '</div>' +
            '<span class="badge ' + stClass + '">' + esc(st) + '</span>' +
          '</div>' +
          '<div class="param-desc">' + esc(l.detection_reason) + '</div>' +
          '<details><summary class="mono">Parameters (' + (edited ? edited + " edited / " : "") + (l.parameter_specs || []).length + ')</summary><div class="param-box">' + paramControls + '</div></details>' +
        '</div>';
      }).join("");

      root.querySelectorAll("[data-select-layer]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const ly = btn.dataset.selectLayer;
          if (selectedSet.has(ly)) selectedSet.delete(ly);
          else selectedSet.add(ly);
          renderLayers();
        });
      });

      root.querySelectorAll("[data-key]").forEach((el) => {
        if (el.dataset.ptype === "bool") {
          el.addEventListener("click", () => {
            const ly = el.dataset.layer, k = el.dataset.key;
            const next = el.getAttribute("aria-checked") !== "true";
            paramOverrides[ly] = Object.assign({}, paramOverrides[ly], { [k]: next });
            el.setAttribute("aria-checked", next ? "true" : "false");
          });
        } else {
          el.addEventListener("change", (e) => {
            const ly = e.target.dataset.layer, k = e.target.dataset.key, tp = e.target.dataset.ptype;
            let parsed;
            if (tp === "int") parsed = parseInt(e.target.value, 10);
            else if (tp === "float") parsed = parseFloat(e.target.value);
            else if (tp === "list") parsed = e.target.value.split(",").map((s) => s.trim()).filter(Boolean);
            else parsed = e.target.value;
            paramOverrides[ly] = Object.assign({}, paramOverrides[ly], { [k]: parsed });
          });
        }
      });
    }

    document.getElementById("mode-auto").addEventListener("click", () => { mode = "auto"; renderLayers(); });
    document.getElementById("mode-manual").addEventListener("click", () => { mode = "manual"; renderLayers(); });
    document.getElementById("btn-detect").addEventListener("click", () => vscode.postMessage({ type: "detect" }));
    document.getElementById("btn-rem").addEventListener("click", () => vscode.postMessage({ type: "planRemediation" }));
    document.getElementById("btn-prompt").addEventListener("click", () => vscode.postMessage({ type: "exportPrompt" }));
    document.getElementById("btn-run").addEventListener("click", () => {
      vscode.postMessage({
        type: "runAudit",
        selectionMode: mode,
        selectedLayers: Array.from(selectedSet),
        layerParameters: paramOverrides,
        allPhases: document.getElementById("all-phases").checked,
      });
    });

    window.addEventListener("message", (event) => {
      const msg = event.data;
      if (msg.type === "detected" && msg.payload) {
        detectedLayers = msg.payload.layers || [];
        selectedSet = new Set(msg.payload.detected_layers || []);
        renderLayers();
      } else if (msg.type === "auditResult" && msg.payload) {
        const rd = msg.payload.release_decision || {};
        lastStatuses = {};
        for (const la of (msg.payload.layer_assessments || [])) {
          lastStatuses[la.layer] = la.status;
        }
        document.getElementById("verdict-banner").innerHTML =
          '<div class="layer-card reveal"><span class="badge b-' + esc(rd.verdict || "NOT_TESTED") + '">' + esc(rd.verdict || "DONE") + '</span> ' +
          '<span class="mono">' + (msg.payload.findings || []).length + ' finding(s)</span><div class="param-desc" style="margin-top:4px;">' + esc(rd.summary || "") + '</div></div>';
        renderLayers();
      } else if (msg.type === "remediationPlan" && msg.payload) {
        const patches = msg.payload.patches || [];
        document.getElementById("rem-container").innerHTML =
          '<h3 style="margin-top:10px;">Remediation Preview (' + patches.length + ')</h3>' +
          patches.map((p) => '<div class="layer-card reveal"><strong class="mono">' + esc(p.rule_id) + '</strong>: ' + esc(p.summary) + '<pre>' + fmtDiff((p.edits && p.edits[0] && p.edits[0].unified_diff) || "") + '</pre></div>').join("");
      } else if (msg.type === "promptExported" && msg.payload) {
        const saved = msg.payload.saved_path ? 'Saved to: ' + msg.payload.saved_path : 'Generated in memory';
        const txt = String(msg.payload.prompt_text || '');
        document.getElementById("rem-container").innerHTML =
          '<h3 style="margin-top:10px;">AI Fix Prompt (.txt)</h3>' +
          '<div class="layer-card reveal"><div class="param-desc" style="margin-bottom:4px;">' + esc(saved) + '</div>' +
          '<pre style="max-height:260px;white-space:pre-wrap;word-break:break-word;">' + esc(txt) + '</pre></div>';
      } else if (msg.type === "error") {
        document.getElementById("verdict-banner").textContent = "Error: " + msg.message;
      }
    });
  </script>
</body>
</html>`;
  }
}
