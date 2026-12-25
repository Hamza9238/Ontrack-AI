import { ChildProcessWithoutNullStreams, spawn } from "child_process";
import * as path from "path";
import * as vscode from "vscode";
import { OnTrackSidebarProvider } from "./sidebarProvider";

interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code: number; message: string };
}

interface LspDiagnostic {
  range: {
    start: { line: number; character: number };
    end: { line: number; character: number };
  };
  severity?: number;
  code?: string;
  source?: string;
  message: string;
}

export class OnTrackLspClient implements vscode.Disposable {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private buffer = Buffer.alloc(0);
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly onDiagnosticsEmitter = new vscode.EventEmitter<{
    uri: string;
    diagnostics: LspDiagnostic[];
  }>();
  public readonly onDiagnostics = this.onDiagnosticsEmitter.event;

  constructor(
    private readonly pythonPath: string,
    private readonly workspaceRoot: string,
    private readonly extraPythonPath?: string,
  ) {}

  public async start(initOptions: Record<string, unknown>): Promise<void> {
    const env = { ...process.env };
    if (this.extraPythonPath) {
      env.PYTHONPATH = env.PYTHONPATH
        ? `${this.extraPythonPath}${path.delimiter}${env.PYTHONPATH}`
        : this.extraPythonPath;
    }

    this.proc = spawn(this.pythonPath, ["-m", "ontrack.cli", "lsp"], {
      cwd: this.workspaceRoot,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });

    this.proc.stdout.on("data", (chunk: Buffer) => this.handleChunk(chunk));
    this.proc.on("exit", () => {
      for (const p of this.pending.values()) {
        p.reject(new Error("OnTrack LSP process exited."));
      }
      this.pending.clear();
    });

    await this.sendRequest("initialize", {
      processId: process.pid,
      rootUri: vscode.Uri.file(this.workspaceRoot).toString(),
      initializationOptions: initOptions,
      capabilities: {},
    });
    this.sendNotification("initialized", {});
  }

  public sendNotification(method: string, params: Record<string, unknown>): void {
    this.writeMessage({ jsonrpc: "2.0", method, params });
  }

  public sendRequest<T = unknown>(
    method: string,
    params: Record<string, unknown>,
  ): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (val: unknown) => void,
        reject,
      });
      this.writeMessage({ jsonrpc: "2.0", id, method, params });
    });
  }

  public executeCommand<T = unknown>(
    command: string,
    args: Record<string, unknown>[] = [],
  ): Promise<T> {
    return this.sendRequest<T>("workspace/executeCommand", {
      command,
      arguments: args,
    });
  }

  private writeMessage(msg: JsonRpcMessage): void {
    if (!this.proc || !this.proc.stdin.writable) return;
    const body = Buffer.from(JSON.stringify(msg), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    this.proc.stdin.write(Buffer.concat([header, body]));
  }

  private handleChunk(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (true) {
      const sep = this.buffer.indexOf("\r\n\r\n");
      if (sep === -1) return;
      const headerText = this.buffer.subarray(0, sep).toString("ascii");
      const match = /Content-Length:\s*(\d+)/i.exec(headerText);
      if (!match) {
        this.buffer = this.buffer.subarray(sep + 4);
        continue;
      }
      const len = parseInt(match[1], 10);
      const total = sep + 4 + len;
      if (this.buffer.length < total) return;
      const jsonBytes = this.buffer.subarray(sep + 4, total);
      this.buffer = this.buffer.subarray(total);

      const msg = JSON.parse(jsonBytes.toString("utf8")) as JsonRpcMessage;
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(msg.error.message));
        } else {
          entry.resolve(msg.result);
        }
      } else if (msg.method === "textDocument/publishDiagnostics" && msg.params) {
        this.onDiagnosticsEmitter.fire({
          uri: String(msg.params.uri || ""),
          diagnostics: (msg.params.diagnostics as LspDiagnostic[]) || [],
        });
      }
    }
  }

  public dispose(): void {
    if (this.proc) {
      try {
        this.sendNotification("exit", {});
      } catch {
        // ignore
      }
      this.proc.kill();
      this.proc = null;
    }
    this.onDiagnosticsEmitter.dispose();
  }
}

function mapSeverity(lspSev?: number): vscode.DiagnosticSeverity {
  if (lspSev === 1) return vscode.DiagnosticSeverity.Error;
  if (lspSev === 2) return vscode.DiagnosticSeverity.Warning;
  if (lspSev === 3) return vscode.DiagnosticSeverity.Information;
  return vscode.DiagnosticSeverity.Hint;
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) return;

  const cfg = vscode.workspace.getConfiguration("ontrack");
  const diagnostics = vscode.languages.createDiagnosticCollection("ontrack-ai");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 90);
  statusBar.text = "$(shield) OnTrack AI";
  statusBar.command = "ontrack.runAudit";
  statusBar.show();

  const workspaceRoot = folder.uri.fsPath;
  const pythonPath = cfg.get<string>("pythonPath", "python");
  const localSrc = path.join(workspaceRoot, "src");
  const lsp = new OnTrackLspClient(pythonPath, workspaceRoot, localSrc);

  lsp.onDiagnostics(({ uri, diagnostics: items }) => {
    const vsUri = vscode.Uri.parse(uri);
    const mapped = items.map((d) => {
      const range = new vscode.Range(
        new vscode.Position(d.range.start.line, d.range.start.character),
        new vscode.Position(d.range.end.line, d.range.end.character),
      );
      const diag = new vscode.Diagnostic(range, d.message, mapSeverity(d.severity));
      diag.code = d.code;
      diag.source = d.source || "OnTrack AI";
      return diag;
    });
    diagnostics.set(vsUri, mapped);
  });

  const sidebar = new OnTrackSidebarProvider(lsp, workspaceRoot, (verdict, total) => {
    statusBar.text = `$(shield) OnTrack: ${verdict} (${total})`;
  });

  context.subscriptions.push(
    diagnostics,
    statusBar,
    lsp,
    vscode.window.registerWebviewViewProvider("ontrack.auditPanel", sidebar),
    vscode.languages.registerCodeActionsProvider(
      { scheme: "file" },
      {
        async provideCodeActions(document) {
          const raw = (await lsp.sendRequest<
            Array<{
              title: string;
              edit?: {
                changes?: Record<
                  string,
                  Array<{
                    range: {
                      start: { line: number; character: number };
                      end: { line: number; character: number };
                    };
                    newText: string;
                  }>
                >;
              };
            }>
          >("textDocument/codeAction", {
            textDocument: { uri: document.uri.toString() },
          })) || [];

          return raw.map((item) => {
            const action = new vscode.CodeAction(
              item.title,
              vscode.CodeActionKind.QuickFix,
            );
            const wsEdit = new vscode.WorkspaceEdit();
            for (const [uriStr, edits] of Object.entries(item.edit?.changes || {})) {
              const targetUri = vscode.Uri.parse(uriStr);
              for (const e of edits) {
                wsEdit.replace(
                  targetUri,
                  new vscode.Range(
                    e.range.start.line,
                    e.range.start.character,
                    e.range.end.line,
                    e.range.end.character,
                  ),
                  e.newText,
                );
              }
            }
            action.edit = wsEdit;
            return action;
          });
        },
      },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
    ),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (vscode.workspace.getConfiguration("ontrack").get<boolean>("runOnSave", true)) {
        lsp.sendNotification("textDocument/didSave", {
          textDocument: { uri: doc.uri.toString() },
        });
      }
    }),
    vscode.commands.registerCommand("ontrack.detectLayers", () => sidebar.triggerDetect()),
    vscode.commands.registerCommand("ontrack.runAudit", () => sidebar.triggerRunAudit()),
    vscode.commands.registerCommand("ontrack.planRemediation", () => sidebar.triggerPlanRemediation()),
  );

  try {
    await lsp.start({
      selectionMode: cfg.get<string>("selectionMode", "auto"),
      selectedLayers: cfg.get<string[]>("selectedLayers", []),
      layerParameters: cfg.get<Record<string, Record<string, unknown>>>("layerParameters", {}),
      allPhases: cfg.get<boolean>("allPhases", false),
    });
  } catch (err) {
    vscode.window.showWarningMessage(
      `OnTrack AI LSP could not start (${String(err)}). Ensure Python and \`ontrack-ai\` are installed.`,
    );
  }
}

export function deactivate(): void {
  // Cleaned up via context.subscriptions
}
