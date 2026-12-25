import * as vscode from "vscode";
import type { OnTrackLspClient } from "./extension";

interface WebviewCommandMessage {
  type: "detect" | "runAudit" | "planRemediation";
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

  private getHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>OnTrack AI — 14-Layer Audit & Parameters</title>
  <style>
    body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 10px; font-size: 12px; }
    h3 { margin: 0 0 8px; font-size: 13px; }
    .row { display: flex; gap: 6px; margin-bottom: 8px; flex-wrap: wrap; align-items: center; }
    button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 5px 10px; border-radius: 3px; cursor: pointer; font-weight: 600; }
    button.secondary { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
    .layer-card { border: 1px solid var(--vscode-panel-border); border-radius: 5px; padding: 7px; margin-bottom: 7px; }
    .badge { padding: 1px 6px; border-radius: 999px; font-size: 10px; font-weight: 700; text-transform: uppercase; }
    .b-PASS, .b-READY { background: rgba(34,197,94,0.2); color: #4ade80; }
    .b-FAIL, .b-BLOCKED { background: rgba(239,68,68,0.2); color: #f87171; }
    .b-PARTIAL, .b-CONDITIONAL { background: rgba(245,158,11,0.2); color: #fbbf24; }
    .b-NOT_TESTED, .b-NOT_APPLICABLE, .b-NEEDS_VERIFICATION { background: rgba(148,163,184,0.2); color: #cbd5e1; }
    .param-box { margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--vscode-panel-border); display: grid; gap: 5px; }
    .param-item { display: flex; flex-direction: column; gap: 2px; }
    .param-desc { opacity: 0.75; font-size: 11px; }
    input[type="text"], input[type="number"], select { background: var(--vscode-input-background); color: var(--vscode-input-foreground); border: 1px solid var(--vscode-input-border); padding: 3px 5px; border-radius: 3px; }
    pre { background: var(--vscode-editor-background); padding: 6px; border-radius: 4px; overflow-x: auto; font-size: 11px; }
    summary { cursor: pointer; font-weight: 600; opacity: 0.9; margin-top: 4px; }
  </style>
</head>
<body>
  <h3>OnTrack AI — 14 Layers</h3>
  <div class="row">
    <label for="mode-select">Mode:</label>
    <select id="mode-select">
      <option value="auto">Auto-Detect Layers</option>
      <option value="manual">Manual Layer Selection</option>
    </select>
    <label><input id="all-phases" type="checkbox" /> Deep Phases 3-8</label>
  </div>
  <div class="row">
    <button id="btn-detect" type="button" class="secondary">Auto-Detect</button>
    <button id="btn-run" type="button">Run Audit</button>
    <button id="btn-rem" type="button" class="secondary">Preview Diffs</button>
  </div>
  <div id="verdict-banner" style="margin-bottom:8px;"></div>
  <div id="layers-container">Detecting workspace layers...</div>
  <div id="rem-container"></div>

  <script>
    const vscode = acquireVsCodeApi();
    let detectedLayers = [];
    let selectedSet = new Set();
    let paramOverrides = {};
    let lastStatuses = {};

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }

    function renderLayers() {
      const mode = document.getElementById("mode-select").value;
      const root = document.getElementById("layers-container");
      root.innerHTML = detectedLayers.map((l) => {
        const checked = mode === "auto" ? l.detected : selectedSet.has(l.layer);
        const st = lastStatuses[l.layer] || (l.detected ? "DETECTED" : "NOT_DETECTED");
        const stClass = lastStatuses[l.layer] ? "b-" + lastStatuses[l.layer] : (l.detected ? "b-PASS" : "b-NOT_APPLICABLE");
        const curParams = Object.assign({}, l.effective_parameters, paramOverrides[l.layer] || {});

        const paramControls = (l.parameter_specs || []).map((p) => {
          const val = curParams[p.key];
          let inputHtml = "";
          if (p.param_type === "bool") {
            inputHtml = '<label><input type="checkbox" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="bool" ' + (val ? "checked" : "") + ' /> ' + esc(p.label) + '</label>';
          } else if (p.param_type === "enum") {
            const opts = (p.choices || []).map((c) => '<option value="' + esc(c) + '" ' + (String(val) === c ? "selected" : "") + '>' + esc(c) + '</option>').join("");
            inputHtml = '<label>' + esc(p.label) + '</label><select data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="enum">' + opts + '</select>';
          } else if (p.param_type === "int" || p.param_type === "float") {
            const step = p.param_type === "float" ? "0.1" : "1";
            inputHtml = '<label>' + esc(p.label) + (p.unit ? " (" + esc(p.unit) + ")" : "") + '</label><input type="number" step="' + step + '" value="' + esc(val) + '" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="' + esc(p.param_type) + '" />';
          } else {
            const strVal = Array.isArray(val) ? val.join(", ") : String(val ?? "");
            inputHtml = '<label>' + esc(p.label) + '</label><input type="text" value="' + esc(strVal) + '" data-layer="' + esc(l.layer) + '" data-key="' + esc(p.key) + '" data-ptype="' + esc(p.param_type) + '" />';
          }
          return '<div class="param-item">' + inputHtml + '<div class="param-desc">' + esc(p.description) + '</div></div>';
        }).join("");

        return '<div class="layer-card">' +
          '<div class="row" style="justify-content:space-between;margin-bottom:3px;">' +
            '<label><input type="checkbox" data-select-layer="' + esc(l.layer) + '" ' + (checked ? "checked" : "") + ' ' + (mode === "auto" ? "disabled" : "") + ' /> <strong>' + l.order + '. ' + esc(l.display_name) + '</strong></label>' +
            '<span class="badge ' + stClass + '">' + esc(st) + '</span>' +
          '</div>' +
          '<div class="param-desc">' + esc(l.detection_reason) + '</div>' +
          '<details><summary>Parameters (' + (l.parameter_specs || []).length + ')</summary><div class="param-box">' + paramControls + '</div></details>' +
        '</div>';
      }).join("");

      root.querySelectorAll("[data-select-layer]").forEach((cb) => {
        cb.addEventListener("change", (e) => {
          const layer = e.target.dataset.selectLayer;
          if (e.target.checked) selectedSet.add(layer);
          else selectedSet.delete(layer);
        });
      });

      root.querySelectorAll("[data-key]").forEach((el) => {
        el.addEventListener("change", (e) => {
          const layer = e.target.dataset.layer;
          const key = e.target.dataset.key;
          const ptype = e.target.dataset.ptype;
          let parsed;
          if (ptype === "bool") parsed = e.target.checked;
          else if (ptype === "int") parsed = parseInt(e.target.value, 10);
          else if (ptype === "float") parsed = parseFloat(e.target.value);
          else if (ptype === "list") parsed = e.target.value.split(",").map((s) => s.trim()).filter(Boolean);
          else parsed = e.target.value;
          paramOverrides[layer] = Object.assign({}, paramOverrides[layer], { [key]: parsed });
        });
      });
    }

    document.getElementById("mode-select").addEventListener("change", renderLayers);
    document.getElementById("btn-detect").addEventListener("click", () => vscode.postMessage({ type: "detect" }));
    document.getElementById("btn-rem").addEventListener("click", () => vscode.postMessage({ type: "planRemediation" }));
    document.getElementById("btn-run").addEventListener("click", () => {
      vscode.postMessage({
        type: "runAudit",
        selectionMode: document.getElementById("mode-select").value,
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
          '<span class="badge b-' + esc(rd.verdict || "NOT_TESTED") + '">' + esc(rd.verdict || "DONE") + '</span> ' +
          esc((msg.payload.findings || []).length + " finding(s) — " + (rd.summary || ""));
        renderLayers();
      } else if (msg.type === "remediationPlan" && msg.payload) {
        const patches = msg.payload.patches || [];
        document.getElementById("rem-container").innerHTML =
          '<h3>Remediation Preview (' + patches.length + ' patch(es))</h3>' +
          patches.map((p) => '<div class="layer-card"><strong>' + esc(p.rule_id) + '</strong>: ' + esc(p.summary) + '<pre>' + esc((p.edits && p.edits[0] && p.edits[0].unified_diff) || "") + '</pre></div>').join("");
      } else if (msg.type === "error") {
        document.getElementById("verdict-banner").textContent = "Error: " + msg.message;
      }
    });
  </script>
</body>
</html>`;
  }
}
