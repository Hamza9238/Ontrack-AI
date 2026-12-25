# OnTrack AI — VS Code / Cursor / Windsurf / Antigravity Extension

Brings OnTrack AI's **14-layer engineering audit**, **auto-detected or manual layer selection**, **adjustable per-layer testing parameters**, **inline diagnostics**, and **Phase 10 Quick Fix unified diffs** directly into VS Code and compatible editors (Cursor, Windsurf, VSCodium, Antigravity).

## Features
- **Auto-Detect vs Manual Layer Selection**: Automatically detects which of the 14 engineering layers exist in your workspace, or lets you manually check/uncheck layers in the sidebar.
- **Inspect & Adjust Testing Parameters per Layer**: Expand any layer in the sidebar to see every testing parameter (e.g. `min_coverage_pct`, `max_efferent_coupling`, `entropy_threshold`, `base_concurrency`, `disallow_root_container`) and tune values before running an audit.
- **Inline Editor Diagnostics & Problems Panel**: Powered by OnTrack AI's universal Python Language Server (`python -m ontrack.cli lsp`).
- **One-Click Phase 10 Quick Fix Diffs**: Surface unified-diff patches via VS Code Code Actions (`Ctrl+.` / `Cmd+.`) or preview them in the sidebar.

## Build & Package (`.vsix`)
```bash
cd extensions/vscode
npm install
npm run compile
npx @vscode/vsce package
```
