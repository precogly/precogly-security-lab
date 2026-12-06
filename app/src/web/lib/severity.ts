import type { Severity } from "../../shared/types.ts";

// The charts' severity colours (index.css), validated in light and dark. A
// badge's text stays in the text colour: medium's yellow and dark high's
// orange are under 3:1 against the card, so the colour rides the dot and a
// faint tint, and the word carries the severity.

export const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "border-(--sev-critical)/35 bg-(--sev-critical)/12 text-foreground",
  high: "border-(--sev-high)/35 bg-(--sev-high)/12 text-foreground",
  medium: "border-(--sev-medium)/35 bg-(--sev-medium)/12 text-foreground",
  low: "border-(--sev-low)/35 bg-(--sev-low)/12 text-foreground",
  info: "border-(--sev-info)/35 bg-(--sev-info)/12 text-foreground",
  unknown: "border-(--sev-unknown)/35 bg-(--sev-unknown)/12 text-foreground",
};

export const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-(--sev-critical)",
  high: "bg-(--sev-high)",
  medium: "bg-(--sev-medium)",
  low: "bg-(--sev-low)",
  info: "bg-(--sev-info)",
  unknown: "bg-(--sev-unknown)",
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
  info: "bg-(--sev-info)",
  unknown: "bg-(--sev-unknown)",
};
