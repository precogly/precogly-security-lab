// Adapted from Argus's DetailDrawer. The store keeps no advisory text, fix
// version or PR, so the drawer shows the row's facts and links out for the rest.

import type { Finding } from "../../shared/types.ts";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ecosystem } from "./FindingsTable";
import { SeverityBadge } from "./SeverityBadge";

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border bg-muted/40 px-3 py-2.5">
      <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      <div className="mt-1 break-all font-mono text-sm font-medium">{value}</div>
    </div>
  );
}

export function DetailDrawer({
  finding,
  onClose,
}: {
  finding: Finding | null;
  onClose: () => void;
}) {
  return (
    <Dialog
      open={finding !== null}
      onOpenChange={(open: boolean) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="max-h-[85vh] gap-0 overflow-y-auto sm:max-w-2xl">
        {finding && <FindingBody finding={finding} />}
      </DialogContent>
    </Dialog>
  );
}

function FindingBody({ finding }: { finding: Finding }) {
  return (
    <>
      <DialogHeader>
        <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          {ecosystem(finding.purl)} package
        </div>
        <DialogTitle className="font-mono text-xl">{finding.package}</DialogTitle>
        <DialogDescription className="sr-only">
          {finding.vulnerability} in {finding.package}
        </DialogDescription>
      </DialogHeader>
      <div className="mt-4 flex items-center gap-2.5">
        <SeverityBadge severity={finding.severity} />
        {/* OSV has a page per CVE and GHSA ID, the two kinds Trivy reports for
            application packages. */}
        <a
          href={`https://osv.dev/vulnerability/${encodeURIComponent(finding.vulnerability)}`}
          target="_blank"
          rel="noopener noreferrer"
          className="ml-auto font-mono text-xs text-primary hover:underline"
        >
          {finding.vulnerability} ↗
        </a>
      </div>
      <div className="mt-4 grid grid-cols-2 gap-2.5">
        <Fact label="Installed" value={finding.version} />
        <Fact label="Severity from" value={finding.severitySource ?? "no source rated it"} />
      </div>
      <div className="mt-2.5">
        <Fact label="Package URL" value={finding.purl} />
      </div>
    </>
  );
}
