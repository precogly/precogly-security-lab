// A table's rows a page at a time. The run is already in the browser (the tiles,
// filters and CSV export all work from it), so paging is a slice, not a request.

import { useEffect, useId, useState } from "react";
import { Check, ChevronDown, ChevronLeft, ChevronRight } from "lucide-react";
import { Select } from "radix-ui";
import { Button } from "@/components/ui/button";

// The page sizes MUI's table offers by default; Ant Design's differ only in 20
// for 25. 50 is the default: about two screens of rows, so a 900-finding image
// run is 18 pages.
export const PAGE_SIZES = [10, 25, 50, 100] as const;
const DEFAULT_SIZE = 50;
// The chosen size, kept across tables and visits, as the theme is.
const SIZE_KEY = "page-size";

function storedSize(): number {
  const n = Number(localStorage.getItem(SIZE_KEY));
  return (PAGE_SIZES as readonly number[]).includes(n) ? n : DEFAULT_SIZE;
}

/**
 * The current page of `rows`, and the pager's props. The page goes back to the
 * first whenever a value in `reset` changes (the filters, sort and view), so a
 * narrower filter never leaves the table on a page past its end. `reset` must
 * keep one length, as any hook's dependency list does.
 */
export function usePage<T>(rows: T[], reset: readonly unknown[]): { page: T[]; pager: PagerProps } {
  const [index, setIndex] = useState(0);
  const [size, setSize] = useState(storedSize);
  useEffect(() => setIndex(0), reset);
  const pages = Math.max(1, Math.ceil(rows.length / size));
  // A run loaded with fewer rows than before can leave the index past the end.
  const at = Math.min(index, pages - 1);
  const onSize = (next: number) => {
    localStorage.setItem(SIZE_KEY, String(next));
    setSize(next);
    // The first row on screen stays on screen: row 120 is on page 3 at 50 a
    // page and on page 2 at 100.
    setIndex(Math.floor((at * size) / next));
  };
  return {
    page: rows.slice(at * size, (at + 1) * size),
    pager: { index: at, pages, size, total: rows.length, onPage: setIndex, onSize },
  };
}

interface PagerProps {
  index: number;
  pages: number;
  size: number;
  total: number;
  onPage: (index: number) => void;
  onSize: (size: number) => void;
}

/**
 * Rows per page, "51–100 of 900", and previous and next. Nothing when the rows
 * fit the smallest page, where neither control would change what is shown.
 */
export function Pager({ index, pages, size, total, onPage, onSize }: PagerProps) {
  const label = useId();
  if (total <= PAGE_SIZES[0]) return null;
  const first = index * size + 1;
  const last = Math.min(total, (index + 1) * size);
  return (
    <div className="flex items-center gap-2 text-xs text-muted-foreground">
      <span id={label}>Rows per page</span>
      {/* Radix's Select, styled as the run picker's menu (RunHeader). */}
      <Select.Root value={String(size)} onValueChange={(v) => onSize(Number(v))}>
        <Select.Trigger
          aria-labelledby={label}
          className="inline-flex h-7 items-center gap-1 rounded-md border bg-card px-2 font-mono text-xs text-foreground tabular-nums shadow-xs hover:border-ring/40 focus-visible:ring-2 focus-visible:ring-ring/30 focus-visible:outline-none"
        >
          <Select.Value />
          <Select.Icon>
            <ChevronDown className="size-3.5 text-muted-foreground" />
          </Select.Icon>
        </Select.Trigger>
        <Select.Portal>
          <Select.Content
            position="popper"
            sideOffset={6}
            className="z-50 min-w-(--radix-select-trigger-width) rounded-lg border bg-popover p-1 text-popover-foreground shadow-md"
          >
            <Select.Viewport>
              {PAGE_SIZES.map((n) => (
                <Select.Item
                  key={n}
                  value={String(n)}
                  className="flex cursor-default items-center gap-1.5 rounded-md py-1 pr-3 pl-1.5 font-mono text-xs tabular-nums outline-none select-none data-highlighted:bg-accent"
                >
                  <span className="w-3.5">
                    <Select.ItemIndicator>
                      <Check className="size-3.5" />
                    </Select.ItemIndicator>
                  </span>
                  <Select.ItemText>{n}</Select.ItemText>
                </Select.Item>
              ))}
            </Select.Viewport>
          </Select.Content>
        </Select.Portal>
      </Select.Root>
      <span className="tabular-nums">
        {first}–{last} of {total}
      </span>
      <Button variant="outline" size="icon" className="size-7" disabled={index === 0} onClick={() => onPage(index - 1)} aria-label="Previous page">
        <ChevronLeft />
      </Button>
      <span className="tabular-nums">
        Page {index + 1} of {pages}
      </span>
      <Button
        variant="outline"
        size="icon"
        className="size-7"
        disabled={index === pages - 1}
        onClick={() => onPage(index + 1)}
        aria-label="Next page"
      >
        <ChevronRight />
      </Button>
    </div>
  );
}
