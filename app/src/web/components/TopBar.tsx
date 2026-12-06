// The bar across the top: the app's name, the jobs' tabs grouped by what each
// job looks at, and who is signed in.

import { Crosshair } from "lucide-react";
import { SECTIONS, type Section } from "../../shared/types.ts";
import { cn } from "@/lib/utils";

export interface JobTab {
  name: string;
  title: string;
  section: Section;
  /** Critical and high findings in the job's latest run. */
  urgent: number;
}

export function TopBar({
  tabs,
  job,
  onJob,
  email,
  actions,
}: {
  tabs: JobTab[];
  job: string | null;
  onJob: (job: string) => void;
  email: string | null;
  actions?: React.ReactNode;
}) {
  const sections = SECTIONS.map(([id, label]) => ({ label, tabs: tabs.filter((t) => t.section === id) })).filter(
    (s) => s.tabs.length > 0,
  );
  return (
    <header className="sticky top-0 z-10 border-b bg-sidebar text-sidebar-foreground">
      <div className="mx-auto flex max-w-7xl items-center gap-6 px-8">
        <div className="flex shrink-0 items-center gap-2 py-3">
          <Crosshair className="size-5 text-sidebar-primary" />
          <span className="font-semibold tracking-tight">Precogly lab</span>
        </div>
        <nav className="flex flex-1 items-stretch gap-5 overflow-x-auto" aria-label="Jobs">
          {sections.map((section) => (
            <div
              key={section.label}
              className="flex items-stretch gap-0.5 border-l border-sidebar-border pl-5 first:border-0 first:pl-0"
            >
              <span className="self-center pr-2 text-[10px] font-medium tracking-wider text-sidebar-foreground/50 uppercase">
                {section.label}
              </span>
              {section.tabs.map((tab) => (
                <button
                  key={tab.name}
                  type="button"
                  onClick={() => onJob(tab.name)}
                  aria-current={tab.name === job ? "page" : undefined}
                  title={tab.name}
                  className={cn(
                    "flex items-center gap-1.5 border-b-2 px-2.5 py-3.5 text-sm whitespace-nowrap transition-colors",
                    tab.name === job
                      ? "border-sidebar-primary font-medium text-sidebar-foreground"
                      : "border-transparent text-sidebar-foreground/75 hover:text-sidebar-foreground",
                  )}
                >
                  {tab.title}
                  {tab.urgent > 0 && (
                    <span
                      className="rounded-full bg-orange-500/20 px-1.5 text-[11px] font-medium tabular-nums text-orange-300"
                      aria-label={`${tab.urgent} critical or high`}
                    >
                      {tab.urgent}
                    </span>
                  )}
                </button>
              ))}
            </div>
          ))}
        </nav>
        {actions}
        {email && <span className="truncate text-xs text-sidebar-foreground/60">{email}</span>}
      </div>
    </header>
  );
}
