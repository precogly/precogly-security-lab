import type { Severity } from "../../shared/types.ts";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { SEVERITY_BADGE, SEVERITY_DOT, capitalize } from "@/lib/severity";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge className={cn("gap-1.5 font-medium", SEVERITY_BADGE[severity])}>
      <span
        className={cn("inline-block h-1.5 w-1.5 rounded-full", SEVERITY_DOT[severity])}
      />
      {capitalize(severity)}
    </Badge>
  );
}
