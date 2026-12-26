"""Standalone Extensions & Plugins Hub catalog and in-memory ZIP packager."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any
import zipfile

GITHUB_REPO_URL = "https://github.com/Hamza9238/Ontrack-AI"

_SKIP_DIR_NAMES = frozenset(
    {"node_modules", ".git", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
)


def repo_root() -> Path:
    """Resolve repository root containing extensions/ and plugins/."""
    return Path(__file__).resolve().parents[3]


def render_mcp_config_json() -> str:
    """Return a ready-to-paste MCP server configuration JSON for any MCP client."""
    cfg = {
        "mcpServers": {
            "ontrack-ai": {
                "command": "python",
                "args": ["-m", "ontrack.cli", "mcp", "serve"],
                "env": {
                    "PYTHONPATH": "src",
                },
            }
        }
    }
    return json.dumps(cfg, indent=2) + "\n"


def package_directory_zip(directory: Path, arc_prefix: str) -> bytes:
    """Package a directory into an in-memory ZIP archive, skipping build/VCS artifacts."""
    if not directory.is_dir():
        raise FileNotFoundError(f"Bundle directory not found: {directory}")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(directory.rglob("*")):
            if not item.is_file():
                continue
            rel = item.relative_to(directory)
            if any(part in _SKIP_DIR_NAMES for part in rel.parts):
                continue
            if item.suffix.lower() == ".pyc":
                continue
            arc_name = f"{arc_prefix}/{rel.as_posix()}" if arc_prefix else rel.as_posix()
            zf.write(item, arcname=arc_name)
    return buf.getvalue()


def build_extensions_catalog(base_url: str) -> dict[str, Any]:
    """Return structured catalog, direct download links, and copyable instructions for IDEs & LLMs."""
    clean_base = base_url.rstrip("/")
    mcp_json = render_mcp_config_json().strip()

    neovim_lua = (
        "-- Neovim (vim.lsp.config / lspconfig)\n"
        "vim.lsp.start({\n"
        "  name = 'ontrack-ai',\n"
        "  cmd = { 'python', '-m', 'ontrack.cli', 'lsp' },\n"
        "  root_dir = vim.fs.root(0, { 'pyproject.toml', 'package.json', '.git' }),\n"
        "})"
    )

    items: list[dict[str, Any]] = [
        {
            "id": "vscode-extension",
            "name": "VS Code / Cursor / Windsurf Extension",
            "category": "ide",
            "badge": "IDE Extension",
            "supported_clients": ["VS Code", "Cursor", "Windsurf", "VSCodium"],
            "description": (
                "Sidebar with 14-layer auto-detection, manual layer toggles, editable "
                "testing parameters, inline diagnostics, and one-click AI Fix Prompt (.txt) export."
            ),
            "download_url": f"{clean_base}/api/v1/extensions/download/vscode-extension.zip",
            "download_label": "Download Extension (.zip)",
            "github_url": f"{GITHUB_REPO_URL}/tree/main/extensions/vscode",
            "install_command": (
                "cd extensions/vscode && npm install && npm run compile && npx @vscode/vsce package"
            ),
            "config_snippet": (
                "code --install-extension ontrack-ai-*.vsix\n"
                "# Cursor:\n"
                "cursor --install-extension ontrack-ai-*.vsix"
            ),
            "steps": [
                "Download the extension bundle (.zip) or clone extensions/vscode from GitHub.",
                "Compile and package it into a .vsix file using the command above (requires Node.js).",
                "Install the generated .vsix in VS Code, Cursor, or Windsurf via Extensions → Install from VSIX.",
                "Open any repository and click the OnTrack AI sidebar icon to auto-detect layers & audit.",
            ],
        },
        {
            "id": "antigravity-plugin",
            "name": "Antigravity Plugin Bundle",
            "category": "agent",
            "badge": "Agent Plugin",
            "supported_clients": ["Antigravity IDE", "Antigravity App", "AGY CLI"],
            "description": (
                "Ready-to-import Antigravity plugin containing plugin.json, MCP config, "
                "reusable audit skills, and workspace rules for 14-layer verification."
            ),
            "download_url": f"{clean_base}/api/v1/extensions/download/antigravity-plugin.zip",
            "download_label": "Download Plugin (.zip)",
            "github_url": f"{GITHUB_REPO_URL}/tree/main/plugins/ontrack-ai",
            "install_command": (
                "git clone https://github.com/Hamza9238/Ontrack-AI.git\n"
                "# Load plugins/ontrack-ai in Antigravity Plugins Manager"
            ),
            "config_snippet": mcp_json,
            "steps": [
                "Download the Antigravity Plugin (.zip) and extract it into your local plugins directory.",
                "Open Plugins Manager in Antigravity and load the ontrack-ai plugin folder.",
                "Ensure Python 3.11+ with `pip install -e .` is available on PATH.",
                "Ask your agent: 'Auto-detect which of the 14 engineering layers exist in this project.'",
            ],
        },
        {
            "id": "mcp-server",
            "name": "MCP Server (Claude Code, Cursor, Windsurf, Cline & Any MCP Client)",
            "category": "agent",
            "badge": "MCP Protocol",
            "supported_clients": [
                "Claude Code",
                "Claude Desktop",
                "Cursor",
                "Windsurf",
                "Cline",
                "Zed",
                "Any MCP LLM",
            ],
            "description": (
                "Standard Model Context Protocol stdio server exposing layer auto-detection, "
                "parameter tuning, 14-layer audits, remediation diffs, and .txt fix prompt generation."
            ),
            "download_url": f"{clean_base}/api/v1/extensions/download/mcp-config.json",
            "download_label": "Download mcp_config.json",
            "github_url": f"{GITHUB_REPO_URL}/blob/main/src/ontrack/mcp/server.py",
            "install_command": "claude mcp add ontrack-ai -- python -m ontrack.cli mcp serve",
            "config_snippet": mcp_json,
            "steps": [
                "Install OnTrack AI locally: `pip install -e .` from the repo root.",
                "Download `mcp_config.json` or paste the snippet into your client's MCP settings file.",
                "For Claude Code CLI, run the `claude mcp add` command above.",
                "Restart your IDE or agent — tools like `ontrack_detect_layers` and `ontrack_generate_fix_prompt` appear immediately.",
            ],
        },
        {
            "id": "lsp-server",
            "name": "LSP Server (Neovim, Zed, JetBrains, Emacs, Helix)",
            "category": "ide",
            "badge": "LSP Stdio",
            "supported_clients": ["Neovim", "Zed", "JetBrains IDEs", "Emacs", "Helix"],
            "description": (
                "Language Server Protocol server streaming real-time 14-layer diagnostics, "
                "code actions, and `ontrack.exportFixPrompt` commands over stdio."
            ),
            "download_url": None,
            "download_label": "",
            "github_url": f"{GITHUB_REPO_URL}/blob/main/src/ontrack/lsp/server.py",
            "install_command": "python -m ontrack.cli lsp",
            "config_snippet": neovim_lua,
            "steps": [
                "Install OnTrack AI in your Python environment (`pip install -e .`).",
                "Configure your editor's LSP client to launch `python -m ontrack.cli lsp` over stdio.",
                "Save files or invoke `ontrack.runAudit` / `ontrack.exportFixPrompt` commands from your editor.",
            ],
        },
        {
            "id": "any-llm-prompt",
            "name": "Any LLM Workflow (ChatGPT, Gemini, Claude Web, Codex, Local Models)",
            "category": "llm",
            "badge": "Universal .txt",
            "supported_clients": [
                "ChatGPT",
                "Gemini",
                "Claude Web",
                "OpenAI Codex",
                "Ollama / Local LLMs",
            ],
            "description": (
                "Generate a structured plain-text 14-layer diagnosis and step-by-step fix prompt (.txt) "
                "you can paste or attach directly into any LLM without installing plugins."
            ),
            "download_url": None,
            "download_label": "",
            "github_url": f"{GITHUB_REPO_URL}/blob/main/src/ontrack/reporting/exporters.py",
            "install_command": "python -m ontrack.cli prompt . -o ontrack-fix-prompt.txt",
            "config_snippet": (
                "python -m ontrack.cli audit . --prompt-out ontrack-fix-prompt.txt\n"
                "# Or open any scan in this web console → 'AI Fix Prompt (.txt)' tab → Download .txt"
            ),
            "steps": [
                "Run `python -m ontrack.cli prompt <project-path> -o ontrack-fix-prompt.txt`, or download it from any scan report tab.",
                "Upload or paste `ontrack-fix-prompt.txt` into ChatGPT, Gemini, Claude, Codex, or any coding agent.",
                "After the LLM applies fixes, re-run OnTrack AI to verify resolved blockers and zero regressions.",
            ],
        },
    ]

    return {
        "repository_url": GITHUB_REPO_URL,
        "items": items,
    }
