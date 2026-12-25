"""Universal Language Server Protocol (LSP) server for OnTrack AI (`ontrack lsp`)."""

from ontrack.lsp.server import OnTrackLanguageServer, serve_lsp_stdio

__all__ = ["OnTrackLanguageServer", "serve_lsp_stdio"]
