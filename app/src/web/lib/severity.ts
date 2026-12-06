import type { Severity } from "../../shared/types.ts";

// Argus's palette (red, orange, amber, blue), with the store's `medium` where
// Argus has GitHub's `moderate`, and grey for `unknown`, which Argus lacks.

export const SEVERITY_BADGE: Record<Severity, string> = {
  critical:
    "bg-red-100 text-red-700 border border-red-200 dark:bg-red-950/60 dark:text-red-400 dark:border-red-900/50",
  high: "bg-orange-100 text-orange-700 border border-orange-200 dark:bg-orange-950/60 dark:text-orange-400 dark:border-orange-900/50",
  medium:
    "bg-amber-100 text-amber-700 border border-amber-200 dark:bg-amber-950/60 dark:text-amber-400 dark:border-amber-900/50",
  low: "bg-blue-100 text-blue-700 border border-blue-200 dark:bg-blue-950/60 dark:text-blue-400 dark:border-blue-900/50",
  unknown:
    "bg-zinc-100 text-zinc-600 border border-zinc-200 dark:bg-zinc-900/60 dark:text-zinc-400 dark:border-zinc-800",
};

export const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-blue-500",
  unknown: "bg-zinc-400",
};

export function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Solid fills, for bars and tile accents: the charts' colours (index.css). */
export const SEVERITY_BG: Record<Severity, string> = {
  critical: "bg-(--sev-critical)",
  high: "bg-(--sev-high)",
  medium: "bg-(--sev-medium)",
  low: "bg-(--sev-low)",
  unknown: "bg-(--sev-unknown)",
};
