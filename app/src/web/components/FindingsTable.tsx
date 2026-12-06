// Adapted from Argus's FindingsTable: one row per (vulnerability, package), as
// the store keeps them, rather than Argus's per-package rollup with fix PRs.

import type { Finding } from "../../shared/types.ts";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { SeverityBadge } from "./SeverityBadge";

/** The purl's type, `pypi` in `pkg:pypi/django@4.2.0`. */
export function ecosystem(purl: string): string {
  return /^pkg:([^/]+)\//.exec(purl)?.[1] ?? "";
}

export function FindingsTable({
  findings,
  onSelect,
  empty,
}: {
  findings: Finding[];
  onSelect: (f: Finding) => void;
  empty: string;
}) {
  if (findings.length === 0) {
    return <div className="p-12 text-center text-sm text-muted-foreground">{empty}</div>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Severity</TableHead>
          <TableHead>Package</TableHead>
          <TableHead>Installed</TableHead>
          <TableHead>Vulnerability</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {findings.map((f) => (
          <TableRow
            key={`${f.vulnerability}:${f.purl}`}
            className="cursor-pointer"
            tabIndex={0}
            onClick={() => onSelect(f)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelect(f);
              }
            }}
          >
            <TableCell>
              <SeverityBadge severity={f.severity} />
            </TableCell>
            <TableCell>
              <span className="font-mono font-medium">{f.package}</span>
              <span className="ml-1.5 font-mono text-[10px] uppercase tracking-wide text-muted-foreground">
                {ecosystem(f.purl)}
              </span>
            </TableCell>
            <TableCell className="font-mono text-muted-foreground">{f.version}</TableCell>
            <TableCell className="font-mono">{f.vulnerability}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
