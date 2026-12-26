"use client";

import { useEffect, useState } from "react";

const THEME_KEY = "ontrack_theme";

export function ThemeToggle() {
  const [theme, setTheme] = useState<"dark" | "light">("dark");

  useEffect(() => {
    const saved = window.localStorage.getItem(THEME_KEY);
    const initial = saved === "light" || saved === "dark" ? saved : "dark";
    setTheme(initial);
    document.documentElement.setAttribute("data-theme", initial);
  }, []);

  function toggle() {
    const next = theme === "light" ? "dark" : "light";
    setTheme(next);
    window.localStorage.setItem(THEME_KEY, next);
    document.documentElement.setAttribute("data-theme", next);
  }

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label="Toggle light or dark theme"
      title="Toggle light or dark theme"
      className="btn-tactile rounded-md border border-line-subtle bg-surface-2 px-2.5 py-1.5 font-mono text-[11px] font-medium text-ink-1 hover:border-line-strong"
    >
      {theme === "light" ? "Dark" : "Light"}
    </button>
  );
}
