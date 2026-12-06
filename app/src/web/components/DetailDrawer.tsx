// One finding in full, adapted from Argus's DetailDrawer: the advisory text,
// the fix, CVSS, CWE and references the store keeps (docs/design.md, "The findings store").

import { ExternalLink } from "lucide-react";
import type { Finding, RunFinding } from "../../shared/types.ts";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ecosystem, formatDate, isWebUrl } from "@/lib/format";
import { SeverityBadge } from "./SeverityBadge";

type Row = Finding & Partial<Pick<RunFinding, "isNew" | "firstSeen">>;

export function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border bg-muted/40 px-3 py-2.5">
      <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      <div className="mt-1 break-all font-mono text-sm font-medium">{children}</div>
    </div>
  );
}

export function Section({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="mt-5">
      <div className="mb-1.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      {children}
    </div>
  );
}

export function Link({ href, children }: { href: string; children: React.ReactNode }) {
  if (!isWebUrl(href)) return <span className="break-all text-muted-foreground">{children}</span>;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 break-all text-primary hover:underline"
    >
      {children}
      <ExternalLink className="size-3 shrink-0" />
    </a>
  );
}

export function DetailDrawer({ finding, onClose }: { finding: Row | null; onClose: () => void }) {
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

function FindingBody({ finding: f }: { finding: Row }) {
  const fix = f.fixedVersion ?? (f.status === "fixed" ? "fixed" : null);
  return (
    <>
      <DialogHeader>
        <div className="flex items-center gap-2">
          <SeverityBadge severity={f.severity} />
          {f.isNew && (
            <span className="rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-primary">
              New
            </span>
          )}
          <span className="font-mono text-xs text-muted-foreground">{f.vulnerability}</span>
        </div>
        <DialogTitle className="text-lg leading-snug">
          {f.title ?? `${f.vulnerability} in ${f.package}`}
        </DialogTitle>
        <DialogDescription className="sr-only">
          {f.vulnerability} in {f.package}
        </DialogDescription>
      </DialogHeader>

      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        <Fact label={`${ecosystem(f.purl)} package`}>{f.package}</Fact>
        <Fact label="Installed">{f.version}</Fact>
        <Fact label="Fix">
          {fix ? (
            <span className="text-emerald-700 dark:text-emerald-400">{fix}</span>
          ) : (
            (f.status?.replaceAll("_", " ") ?? "unknown")
          )}
        </Fact>
        <Fact label={f.cvssSource ? `CVSS v3 (${f.cvssSource})` : "CVSS v3"}>
          {f.cvssScore?.toFixed(1) ?? "—"}
        </Fact>
        <Fact label="Severity from">{f.severitySource ?? "no source rated it"}</Fact>
        <Fact label={f.firstSeen ? "First seen" : "Published"}>
          {f.firstSeen ? formatDate(f.firstSeen) : f.published ? formatDate(f.published) : "—"}
        </Fact>
      </div>

      {f.cvssVector && (
        <div className="mt-2.5 break-all rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs text-muted-foreground">
          {f.cvssVector}
        </div>
      )}

      {f.description && (
        <Section label="Description">
          <p className="text-sm leading-relaxed whitespace-pre-line">{f.description}</p>
        </Section>
      )}

      {f.cwe.length > 0 && (
        <Section label="Weakness">
          <div className="flex flex-wrap gap-2 font-mono text-xs">
            {f.cwe.map((c) => (
              <Link key={c} href={`https://cwe.mitre.org/data/definitions/${c.replace(/^CWE-/, "")}.html`}>
                {c}
              </Link>
            ))}
          </div>
        </Section>
      )}

      <Section label="Links">
        <div className="flex flex-col gap-1 text-xs">
          {f.primaryUrl && <Link href={f.primaryUrl}>{f.primaryUrl}</Link>}
          {/* OSV has a page per CVE and GHSA ID, the two kinds Trivy reports for
              application packages. */}
          <Link href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerability)}`}>
            osv.dev/vulnerability/{f.vulnerability}
          </Link>
        </div>
        {f.refs.length > 0 && (
          <details className="mt-2 text-xs">
            <summary className="cursor-pointer text-muted-foreground">
              {f.refs.length} references
            </summary>
            <div className="mt-1.5 flex flex-col gap-1">
              {f.refs.map((r) => (
                <Link key={r} href={r}>
                  {r}
                </Link>
              ))}
            </div>
          </details>
        )}
      </Section>

      <Section label="Package URL">
        <div className="break-all font-mono text-xs text-muted-foreground">{f.purl}</div>
      </Section>
    </>
  );
}
