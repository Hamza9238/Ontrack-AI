"use client";

import { useEffect, useState } from "react";
import { ontrackApi } from "@/lib/api";
import type { ExtensionCatalogItem } from "@/types/ontrack";

type Cat = "all" | "ide" | "agent" | "llm";

export function ExtensionsHub() {
  const [items, setItems] = useState<ExtensionCatalogItem[]>([]);
  const [category, setCategory] = useState<Cat>("all");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    void ontrackApi
      .extensionsCatalog()
      .then((res) => setItems(res.items))
      .catch((err) =>
        setError(
          err instanceof Error
            ? err.message
            : "Could not load extensions catalog.",
        ),
      )
      .finally(() => setLoading(false));
  }, []);

  const visible =
    category === "all" ? items : items.filter((it) => it.category === category);

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1400);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <div className="animate-panel-reveal space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 rounded-xl border border-line-subtle bg-surface-1 p-6">
        <div>
          <span className="inline-flex rounded-full border border-signal-ai/40 bg-signal-ai/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-signal-ai">
            IDE &amp; LLM Integrations
          </span>
          <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-ink-1">
            Plugins, Extensions &amp; Any-LLM Setup
          </h1>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-ink-2">
            Download extensions and configs directly for VS Code, Cursor,
            Windsurf, Antigravity, Claude Code, Neovim, Zed, JetBrains, or use
            the universal plain-text fix prompt with any LLM.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Filter extensions"
          className="inline-flex gap-1 rounded-lg border border-line-subtle bg-surface-well p-1"
        >
          {(
            [
              ["all", "All"],
              ["ide", "IDEs & Editors"],
              ["agent", "AI Agents & MCP"],
              ["llm", "Any LLM"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={category === key}
              onClick={() => setCategory(key)}
              className={`btn-tactile rounded-md px-3 py-1.5 text-xs font-medium ${
                category === key
                  ? "bg-ink-1 text-canvas"
                  : "text-ink-2 hover:text-ink-1"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {loading && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="h-64 rounded-xl skeleton-bar" />
          <div className="h-64 rounded-xl skeleton-bar" />
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-signal-fail/40 bg-signal-fail/10 p-4 text-xs text-signal-fail">
          {error}
        </div>
      )}

      {!loading && !error && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {visible.map((item) => (
            <article
              key={item.id}
              className="card-interactive flex flex-col gap-3 rounded-xl border border-line-subtle bg-surface-1 p-5"
            >
              <div className="flex items-start justify-between gap-2">
                <h2 className="font-display text-base font-semibold text-ink-1">
                  {item.name}
                </h2>
                <span className="shrink-0 rounded-full border border-signal-ai/40 bg-signal-ai/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-signal-ai">
                  {item.badge}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-ink-2">
                {item.description}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {item.supported_clients.map((c) => (
                  <span
                    key={c}
                    className="rounded border border-line-subtle bg-surface-2 px-2 py-0.5 font-mono text-[10px] text-ink-2"
                  >
                    {c}
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                {item.download_url && (
                  <a
                    href={item.download_url}
                    className="btn-tactile rounded-md bg-signal-pass px-3 py-1.5 text-xs font-semibold text-white"
                  >
                    {item.download_label || "Download"}
                  </a>
                )}
                <a
                  href={item.github_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn-tactile rounded-md border border-line-subtle bg-surface-2 px-3 py-1.5 text-xs font-medium text-ink-1 hover:border-line-strong"
                >
                  View on GitHub
                </a>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase text-ink-3">
                    Install / Run Command
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText(`${item.id}-cmd`, item.install_command)
                    }
                    className="font-mono text-[11px] font-semibold text-signal-pass hover:underline"
                  >
                    {copiedId === `${item.id}-cmd` ? "Copied!" : "Copy"}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-lg border border-line-subtle bg-surface-well p-3 font-mono text-[11px] text-ink-1">
                  {item.install_command}
                </pre>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase text-ink-3">
                    Configuration Snippet
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText(`${item.id}-cfg`, item.config_snippet)
                    }
                    className="font-mono text-[11px] font-semibold text-signal-pass hover:underline"
                  >
                    {copiedId === `${item.id}-cfg` ? "Copied!" : "Copy"}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-lg border border-line-subtle bg-surface-well p-3 font-mono text-[11px] text-ink-1">
                  {item.config_snippet}
                </pre>
              </div>

              <ol className="list-decimal space-y-1 pl-4 text-xs text-ink-3">
                {item.steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
