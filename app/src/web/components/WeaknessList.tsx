// A finding's CWE and OWASP ids, each with its name and a link to its page.

import { Link } from "@/components/DetailDrawer";
import { useCweNames, weakness } from "@/lib/weakness";

export function WeaknessList({ ids }: { ids: string[] }) {
  const cweNames = useCweNames();
  return (
    <ul className="flex flex-col gap-1 text-xs">
      {ids.map((id) => {
        const w = weakness(id, cweNames);
        const label = (
          <>
            <span className="font-mono">{id.startsWith("CWE-") ? id : `OWASP ${id}`}</span>
            {w.name && <span className="text-muted-foreground">{w.name}</span>}
          </>
        );
        return (
          <li key={id} className="flex gap-2">
            {w.href ? <Link href={w.href}>{label}</Link> : <span className="flex gap-2">{label}</span>}
          </li>
        );
      })}
    </ul>
  );
}
