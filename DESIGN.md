# OnTrack AI™ — Design System & Motion Specification

This document defines the unified visual language, accessibility contracts, and motion standards applied across the **Next.js Web Dashboard** (`web/`), the **Built-in Zero-Node Console** (`src/ontrack/web/static/index.html`), and the **VS Code / Cursor / Windsurf Extension Sidebar** (`extensions/vscode/`).

## 1. Aesthetic Direction (`frontend-design`)
- **Theme**: *Swiss-Industrial Verification Console* — matte obsidian surfaces, razor-sharp hairlines, crisp monochrome primary controls, and semantic telemetry accents reserved exclusively for verification truth.
- **Signature Element**: The **14-Layer Telemetry Rail** — a 14-segment interactive strip giving instant, non-numeric visibility into every layer's honest 6-state status (`PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, `INCONCLUSIVE`).

## 2. Color & Contrast Tokens (`improve-ui`)
All text tokens meet WCAG AA contrast on their target surfaces without ad-hoc opacity hacks:

| Token | Hex | Role |
| :--- | :--- | :--- |
| `--bg-canvas` | `#090A0D` | Primary application canvas |
| `--surface-1` | `#111318` | Primary cards, panels, header |
| `--surface-2` | `#171A22` | Controls, interactive rows, hover fills |
| `--surface-well` | `#06070A` | Code blocks, raw evidence, unified diffs |
| `--line-subtle` | `#232834` | Hairline structural borders |
| `--line-strong` | `#353D4E` | Active / hover borders |
| `--ink-1` | `#F3F5F8` | Primary headings & high-emphasis labels |
| `--ink-2` | `#B2BAC9` | Body text & descriptions |
| `--ink-3` | `#7A8496` | Metadata, secondary captions |
| `--accent-primary` | `#F3F5F8` | High-contrast monochrome primary CTA (`#090A0D` ink) |
| `--signal-pass` | `#34D399` | Verified PASS / READY / diff additions |
| `--signal-fail` | `#F43F5E` | Confirmed FAIL / BLOCKED / Critical / diff deletions |
| `--signal-warn` | `#F59E0B` | PARTIAL / CONDITIONAL / High-Medium warnings |
| `--signal-info` | `#94A3B8` | NOT_TESTED / NOT_APPLICABLE / neutral metadata |

### Light Theme Tokens (`:root[data-theme="light"]` — Swiss Paper)
Toggled via the header theme switch and persisted in `localStorage("ontrack_theme")`:

| Token | Hex | Role |
| :--- | :--- | :--- |
| `--bg-canvas` | `#F5F7FB` | Primary application canvas |
| `--surface-1` | `#FFFFFF` | Primary cards, panels, header |
| `--surface-2` | `#EDF1F7` | Controls, interactive rows, hover fills |
| `--surface-well` | `#F1F5F9` | Code blocks, raw evidence, unified diffs |
| `--line-subtle` | `#D6DFEC` | Hairline structural borders |
| `--line-strong` | `#B4C2D6` | Active / hover borders |
| `--ink-1` | `#0F172A` | Primary headings & high-emphasis labels |
| `--ink-2` | `#334155` | Body text & descriptions |
| `--ink-3` | `#5B687C` | Metadata, secondary captions (AA compliant) |
| `--signal-pass` | `#059669` | Verified PASS / READY / diff additions |
| `--signal-fail` | `#E11D48` | Confirmed FAIL / BLOCKED / Critical / diff deletions |
| `--signal-warn` | `#D97706` | PARTIAL / CONDITIONAL / High-Medium warnings |
| `--signal-info` | `#475569` | NOT_TESTED / NOT_APPLICABLE / neutral metadata |
| `--signal-ai` | `#7C3AED` | AI interpretations / INCONCLUSIVE state |

## 3. Typography
- **Display & Headings**: `Space Grotesk` (`-0.025em` tracking, `text-wrap: balance`).
- **UI Body**: `Plus Jakarta Sans` (clean, legible humanist-geometric copy).
- **Telemetry, Rule IDs, Diffs & SHA-256 Digests**: `JetBrains Mono` with `font-variant-numeric: tabular-nums` enforced on all counters, indices, timestamps, and metrics.

## 4. Motion & Interaction Rules (`improve-animations`)
- **Zero `ease-in` curves on UI interactions**:
  - `--ease-out-expo: cubic-bezier(0.23, 1, 0.32, 1)` (`160ms–220ms`) for snaps, hover highlights, tab reveals, and micro-staggers.
  - `--ease-out-drawer: cubic-bezier(0.32, 0.72, 0, 1)` (`240ms`) for parameter drawers and detail reveals.
- **Compositor-Only Animations**: Only `transform` and `opacity` are animated; layout-thrashing properties (`width`, `height`, `top`, `left`, `margin`) are never transitioned.
- **No `scale(0)` Entrances**: Enter transitions start from subtle `scale(0.98)` / `translateY(4px)` + `opacity: 0`.
- **Pointer-Gated Hover**: Hover transforms are wrapped in `@media (hover: hover) and (pointer: fine)` to prevent sticky hover artifacts on touch screens.
- **Graceful Reduced Motion**: `@media (prefers-reduced-motion: reduce)` replaces spatial transforms with brief `120ms` opacity crossfades while preserving state visibility.
