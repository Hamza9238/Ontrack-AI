import type { Metadata } from "next";
import { JetBrains_Mono, Plus_Jakarta_Sans, Space_Grotesk } from "next/font/google";
import Link from "next/link";
import { ThemeToggle } from "@/components/ThemeToggle";
import "./globals.css";

const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  variable: "--font-display",
  weight: ["500", "600", "700"],
  display: "swap",
});

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ["latin"],
  variable: "--font-sans",
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  weight: ["400", "500", "600"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "OnTrack AI™ — 14-Layer Engineering Verification Console",
  description:
    "Evidence-backed Software Engineering Audit, Testing, and Production Readiness Platform across all 14 engineering layers.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      className={`${spaceGrotesk.variable} ${plusJakarta.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen bg-canvas font-sans text-ink-1">
        <header
          style={{ backgroundColor: "var(--header-bg)" }}
          className="sticky top-0 z-30 border-b border-line-subtle backdrop-blur-md"
        >
          <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-3.5">
            <Link
              href="/"
              className="group flex items-center gap-3 focus-visible:rounded-md"
            >
              <span
                aria-hidden="true"
                className="flex h-8 w-8 items-center justify-center rounded-lg border border-line-strong bg-surface-2 font-mono text-xs font-semibold text-signal-pass transition-colors duration-150 group-hover:border-signal-pass/60"
              >
                14
              </span>
              <div className="flex flex-col">
                <span className="font-display text-base font-bold tracking-tight text-ink-1">
                  OnTrack AI<sup className="ml-0.5 text-[10px] text-ink-3">™</sup>
                </span>
                <span className="hidden text-[11px] text-ink-3 sm:inline">
                  Evidence-Backed Engineering Readiness Console
                </span>
              </div>
            </Link>

            <nav aria-label="Primary navigation" className="flex items-center gap-2 text-xs font-medium">
              <Link
                href="/"
                className="btn-tactile rounded-md border border-transparent px-3 py-1.5 text-ink-2 hover:border-line-subtle hover:bg-surface-2 hover:text-ink-1"
              >
                Projects
              </Link>
              <Link
                href="/extensions"
                className="btn-tactile rounded-md border border-transparent px-3 py-1.5 text-ink-2 hover:border-line-subtle hover:bg-surface-2 hover:text-ink-1"
              >
                Plugins &amp; Extensions
              </Link>
              <ThemeToggle />
              <span className="hidden items-center gap-1.5 rounded-full border border-line-subtle bg-surface-2 px-2.5 py-1 font-mono text-[11px] text-ink-2 sm:inline-flex">
                <span className="h-1.5 w-1.5 rounded-full bg-signal-pass" />
                14 Layers · 13 Agents
              </span>
            </nav>
          </div>
        </header>

        <main className="mx-auto max-w-7xl px-6 py-8">{children}</main>
      </body>
    </html>
  );
}
