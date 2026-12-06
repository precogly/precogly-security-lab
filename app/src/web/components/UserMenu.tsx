// The signed-in address as an avatar of its initials, opening a menu with the
// full address and the theme.

import { useEffect, useState } from "react";
import { Check, Monitor, Moon, Sun } from "lucide-react";
import { Popover } from "radix-ui";
import { applyTheme, storedTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";

const THEMES: { id: Theme; label: string; icon: typeof Sun }[] = [
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
  { id: "system", label: "System", icon: Monitor },
];

/** "AL" for ada.lovelace@…, "GR" for grace@…: from the part before the @. */
export function initials(email: string): string {
  const words = email.split("@")[0]!.split(/[._+-]+/).filter(Boolean);
  const letters = words.length > 1 ? words[0]![0]! + words[1]![0]! : (words[0] ?? "?").slice(0, 2);
  return letters.toUpperCase();
}

export function UserMenu({ email }: { email: string }) {
  const [theme, setTheme] = useState<Theme>(storedTheme);
  useEffect(() => applyTheme(theme), [theme]);

  return (
    <Popover.Root>
      <Popover.Trigger
        aria-label={`Signed in as ${email}`}
        className="flex size-8 shrink-0 items-center justify-center rounded-full bg-sidebar-accent text-xs font-semibold text-sidebar-accent-foreground ring-sidebar-ring outline-none hover:ring-2 focus-visible:ring-2"
      >
        {initials(email)}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="end"
          sideOffset={8}
          className="z-50 w-64 rounded-lg border bg-popover p-1 text-popover-foreground shadow-md"
        >
          <div className="px-3 py-2">
            <div className="text-xs text-muted-foreground">Signed in as</div>
            <div className="truncate text-sm font-medium" title={email}>
              {email}
            </div>
          </div>
          <div className="my-1 border-t" />
          <div role="radiogroup" aria-label="Theme">
            <div className="px-3 pt-1.5 pb-1 text-xs text-muted-foreground">Theme</div>
            {THEMES.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                role="radio"
                aria-checked={theme === id}
                onClick={() => setTheme(id)}
                className={cn(
                  "flex w-full items-center gap-2.5 rounded-md px-3 py-1.5 text-sm hover:bg-accent",
                  theme === id && "font-medium",
                )}
              >
                <Icon className="size-4 text-muted-foreground" />
                {label}
                {theme === id && <Check className="ml-auto size-4" />}
              </button>
            ))}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
