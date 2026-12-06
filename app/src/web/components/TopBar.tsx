// The bar across the top: the app's name, a tab per job, and who is signed in.

import { Crosshair } from "lucide-react";
import { cn } from "@/lib/utils";

export function TopBar({
  jobs,
  job,
  onJob,
  email,
  actions,
}: {
  jobs: string[];
  job: string | null;
  onJob: (job: string) => void;
  email: string | null;
  actions?: React.ReactNode;
}) {
  return (
    <header className="sticky top-0 z-10 border-b bg-sidebar text-sidebar-foreground">
      <div className="mx-auto flex max-w-7xl items-center gap-6 px-8">
        <div className="flex items-center gap-2 py-3">
          <Crosshair className="size-5 text-sidebar-primary" />
          <span className="font-semibold tracking-tight">Precogly lab</span>
        </div>
        <nav className="flex flex-1 gap-1 overflow-x-auto" aria-label="Jobs">
          {jobs.map((name) => (
            <button
              key={name}
              type="button"
              onClick={() => onJob(name)}
              aria-current={name === job ? "page" : undefined}
              className={cn(
                "border-b-2 px-3 py-3.5 font-mono text-sm whitespace-nowrap transition-colors",
                name === job
                  ? "border-sidebar-primary text-sidebar-foreground"
                  : "border-transparent text-sidebar-foreground/60 hover:text-sidebar-foreground",
              )}
            >
              {name}
            </button>
          ))}
        </nav>
        {actions}
        {email && <span className="truncate text-xs text-sidebar-foreground/60">{email}</span>}
      </div>
    </header>
  );
}
