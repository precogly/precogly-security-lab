// One code finding in full: the rule's message, where it matched, the matched
// code, and the rule's CWE, OWASP categories and references.

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { location, shortRule } from "@/lib/code";
import { formatDate } from "@/lib/format";
import type { CodeRow } from "./CodeFindingsTable";
import { Fact, Link, Section } from "./DetailDrawer";
import { SeverityBadge } from "./SeverityBadge";

const PRECOGLY_BLOB = "https://github.com/precogly/precogly/blob/";

export function CodeDetailDrawer({
  finding,
  precoglySha,
  onClose,
}: {
  finding: CodeRow | null;
  precoglySha: string;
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
        {finding && <CodeBody finding={finding} precoglySha={precoglySha} />}
      </DialogContent>
    </Dialog>
  );
}

function CodeBody({ finding: f, precoglySha }: { finding: CodeRow; precoglySha: string }) {
  // GitHub's #L40-L42 anchor highlights the lines; a whole-file finding links
  // to the file.
  const lines = f.startLine === null ? "" : `#L${f.startLine}${f.endLine && f.endLine !== f.startLine ? `-L${f.endLine}` : ""}`;
  const source = `${PRECOGLY_BLOB}${precoglySha}/${f.path}${lines}`;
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
          <span className="font-mono text-xs text-muted-foreground">{shortRule(f.rule)}</span>
        </div>
        <DialogTitle className="text-lg leading-snug">{f.title ?? shortRule(f.rule)}</DialogTitle>
        <DialogDescription className="sr-only">
          {f.rule} at {location(f)}
        </DialogDescription>
      </DialogHeader>

      <div className="mt-4 grid grid-cols-2 gap-2.5">
        <Fact label="Location">
          <Link href={source}>{location(f)}</Link>
        </Fact>
        <Fact label="First seen">{f.firstSeen ? formatDate(f.firstSeen) : "—"}</Fact>
      </div>

      <Section label="Message">
        <p className="text-sm leading-relaxed whitespace-pre-line">{f.message}</p>
      </Section>

      {f.code && (
        <Section label="Matched code">
          <pre className="overflow-x-auto rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs leading-relaxed">
            {f.code}
          </pre>
        </Section>
      )}

      {(f.cwe.length > 0 || f.owasp.length > 0) && (
        <Section label="Weakness">
          <div className="flex flex-wrap gap-2 font-mono text-xs">
            {f.cwe.map((c) => (
              <Link key={c} href={`https://cwe.mitre.org/data/definitions/${c.replace(/^CWE-/, "")}.html`}>
                {c}
              </Link>
            ))}
            {f.owasp.map((o) => (
              <span key={o} className="rounded border px-1.5 py-px text-muted-foreground">
                OWASP {o}
              </span>
            ))}
          </div>
        </Section>
      )}

      {f.refs.length > 0 && (
        <Section label="Links">
          <div className="flex flex-col gap-1 text-xs">
            {f.refs.map((r) => (
              <Link key={r} href={r}>
                {r}
              </Link>
            ))}
          </div>
        </Section>
      )}

      <Section label="Rule">
        <div className="break-all font-mono text-xs text-muted-foreground">{f.rule}</div>
      </Section>
    </>
  );
}
