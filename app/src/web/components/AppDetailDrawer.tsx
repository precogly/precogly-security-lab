// One app finding in full: what ZAP found and how to fix it, the URLs it was
// raised on, one instance's parameter and evidence, and the CWE and references.

import { DetailPanel, PanelDescription, PanelHeader, PanelTitle } from "@/components/DetailPanel";
import { urlCount } from "@/lib/app";
import { formatDate } from "@/lib/format";
import { capitalize } from "@/lib/severity";
import type { AppRow } from "./AppFindingsTable";
import { Fact, Link, Section } from "./DetailDrawer";
import { SeverityBadge } from "./SeverityBadge";
import { WeaknessList } from "@/components/WeaknessList";

export function AppDetailDrawer({ finding, onClose }: { finding: AppRow | null; onClose: () => void }) {
  return (
    <DetailPanel open={finding !== null} onClose={onClose}>
      {finding && <AppBody finding={finding} />}
    </DetailPanel>
  );
}

function Text({ label, text }: { label: string; text: string | null }) {
  if (!text) return null;
  return (
    <Section label={label}>
      <p className="text-sm leading-relaxed whitespace-pre-line">{text}</p>
    </Section>
  );
}

function AppBody({ finding: f }: { finding: AppRow }) {
  return (
    <>
      <PanelHeader>
        <div className="flex items-center gap-2">
          <SeverityBadge severity={f.severity} />
          {f.isNew && (
            <span className="rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-primary">
              New
            </span>
          )}
          <span className="font-mono text-xs text-muted-foreground">{f.key}</span>
        </div>
        <PanelTitle className="text-lg leading-snug">{f.title}</PanelTitle>
        <PanelDescription>
          {f.title}, raised on {urlCount(f)}
        </PanelDescription>
      </PanelHeader>

      <div className="mt-4 grid grid-cols-3 gap-2.5">
        <Fact label="URLs">{urlCount(f, false)}</Fact>
        <Fact label="Confidence">{f.confidence ? capitalize(f.confidence) : "—"}</Fact>
        <Fact label="First seen">{f.firstSeen ? formatDate(f.firstSeen) : "—"}</Fact>
      </div>

      <Text label="Description" text={f.description} />
      <Text label="Solution" text={f.solution} />
      <Text label="Other information" text={f.otherInfo} />

      <Section label="URLs">
        <div className="flex flex-col gap-1 font-mono text-xs">
          {f.urls.map((u) => (
            <Link key={u} href={u}>
              {u}
            </Link>
          ))}
        </div>
      </Section>

      {(f.param || f.evidence) && (
        <Section label="Example">
          <div className="flex flex-col gap-1.5 text-xs">
            {f.param && (
              <div>
                <span className="text-muted-foreground">Parameter </span>
                <span className="font-mono">{f.param}</span>
              </div>
            )}
            {f.evidence && (
              <pre className="overflow-x-auto rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all">
                {f.evidence}
              </pre>
            )}
          </div>
        </Section>
      )}

      {f.cwe.length > 0 && (
        <Section label="Weakness">
          <WeaknessList ids={f.cwe} />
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
    </>
  );
}
