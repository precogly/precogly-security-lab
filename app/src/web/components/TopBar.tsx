// The bar across the top: the app's name, the overview and a tab per section
// (what the tools in it look at), and who is signed in.

import { Crosshair } from "lucide-react";
import type { Section } from "../../shared/types.ts";
import { UserMenu } from "@/components/UserMenu";
import { cn } from "@/lib/utils";

/** The overview, a section, or the list of requested runs. */
export type Place = Section | "overview" | "requests";

export interface SectionTab {
  id: Place;
  label: string;
  /**
   * Findings across its tools' latest runs: the critical and high, and all of
   * them. Undefined for the overview and the requests, which are not sections.
   */
  counts?: { urgent: number; total: number };
}

export function TopBar({
  tabs,
  section,
  onSection,
  email,
  actions,
}: {
  tabs: SectionTab[];
  section: Place | null;
  onSection: (section: Place) => void;
  email: string | null;
  actions?: React.ReactNode;
}) {
  return (
    <header className="sticky top-0 z-10 border-b bg-sidebar text-sidebar-foreground">
      <div className="mx-auto flex max-w-[120rem] items-center gap-6 px-8">
        <div className="flex shrink-0 items-center gap-2 py-3">
          <Crosshair className="size-5 text-sidebar-primary" />
          <span className="font-semibold tracking-tight">Precogly lab</span>
        </div>
        <nav className="flex flex-1 items-stretch gap-1 overflow-x-auto" aria-label="Sections">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => onSection(tab.id)}
              aria-current={tab.id === section ? "page" : undefined}
              className={cn(
                "flex items-center gap-1.5 border-b-2 px-3 py-3.5 text-sm whitespace-nowrap transition-colors",
                tab.id === section
                  ? "border-sidebar-primary font-medium text-sidebar-foreground"
                  : "border-transparent text-sidebar-foreground/75 hover:text-sidebar-foreground",
              )}
            >
              {tab.label}
              {tab.counts && <Badge {...tab.counts} />}
            </button>
          ))}
        </nav>
        {actions}
        {email && <UserMenu email={email} />}
      </div>
    </header>
  );
}

// Critical and high in orange when there are any; otherwise the total, muted,
// so a section whose findings are all medium or lower still shows it has some.
function Badge({ urgent, total }: { urgent: number; total: number }) {
  if (urgent > 0) {
    return (
      <span
        className="rounded-full bg-orange-500/20 px-1.5 text-[11px] font-medium tabular-nums text-orange-300"
        aria-label={`${urgent} critical or high`}
      >
        {urgent}
      </span>
    );
  }
  if (total === 0) return null;
  return (
    <span
      className="rounded-full bg-sidebar-foreground/10 px-1.5 text-[11px] font-medium tabular-nums text-sidebar-foreground/70"
      aria-label={`${total} findings, none critical or high`}
    >
      {total}
    </span>
  );
}
