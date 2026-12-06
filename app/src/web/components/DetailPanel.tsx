// Where a finding's detail opens: a column beside the table on a wide screen,
// a dialog over it on a narrower one. The finding bodies use PanelHeader,
// PanelTitle and PanelDescription, which render as the dialog's parts inside a
// dialog and as plain elements in the column, since the dialog's parts only
// work inside a dialog.

import { createContext, useContext, useEffect, useSyncExternalStore } from "react";
import { X } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";

/** Tailwind's 2xl breakpoint, where the column fits beside a readable table. */
export const WIDE = "(min-width: 1536px)";

export function useWide(): boolean {
  return useSyncExternalStore(
    (onChange) => {
      const media = window.matchMedia(WIDE);
      media.addEventListener("change", onChange);
      return () => media.removeEventListener("change", onChange);
    },
    () => window.matchMedia(WIDE).matches,
  );
}

const Inline = createContext(false);

export function DetailPanel({
  open,
  onClose,
  children,
}: {
  open: boolean;
  onClose: () => void;
  children: React.ReactNode;
}) {
  const wide = useWide();

  // The dialog closes on Escape by itself; the column does it here.
  useEffect(() => {
    if (!wide || !open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [wide, open, onClose]);

  if (wide) {
    if (!open) return null;
    return (
      <aside
        aria-label="Finding detail"
        // Below the sticky top bar (56 px) and kept on screen while the table scrolls.
        className="sticky top-20 max-h-[calc(100vh-6rem)] overflow-y-auto rounded-lg border bg-card p-5"
      >
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detail"
          className="float-right -mt-1 -mr-1 rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
        >
          <X className="size-4" />
        </button>
        <Inline.Provider value={true}>{children}</Inline.Provider>
      </aside>
    );
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(next: boolean) => {
        if (!next) onClose();
      }}
    >
      <DialogContent className="max-h-[85vh] gap-0 overflow-y-auto sm:max-w-2xl">{children}</DialogContent>
    </Dialog>
  );
}

export function PanelHeader({ children }: { children: React.ReactNode }) {
  return useContext(Inline) ? (
    <header className="flex flex-col gap-2">{children}</header>
  ) : (
    <DialogHeader>{children}</DialogHeader>
  );
}

export function PanelTitle({ className, children }: { className?: string; children: React.ReactNode }) {
  return useContext(Inline) ? (
    <h2 className={cn("font-semibold", className)}>{children}</h2>
  ) : (
    <DialogTitle className={className}>{children}</DialogTitle>
  );
}

export function PanelDescription({ children }: { children: React.ReactNode }) {
  return useContext(Inline) ? (
    <p className="sr-only">{children}</p>
  ) : (
    <DialogDescription className="sr-only">{children}</DialogDescription>
  );
}

/** The table and, when a finding is open on a wide screen, the column beside it. */
export function WithDetail({
  open,
  table,
  detail,
}: {
  open: boolean;
  table: React.ReactNode;
  detail: React.ReactNode;
}) {
  return (
    <div className={cn("mt-4", open && "2xl:grid 2xl:grid-cols-[minmax(0,1fr)_32rem] 2xl:items-start 2xl:gap-4")}>
      <div>{table}</div>
      {detail}
    </div>
  );
}
