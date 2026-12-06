// How the UI writes times, commits and package types.

const TIME = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});
const DATE = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** "6 Dec, 05:54 UTC": runs are stamped in UTC, so the UI says so. */
export function formatTime(iso: string): string {
  return `${TIME.format(new Date(iso))} UTC`;
}

export function formatDate(iso: string): string {
  return DATE.format(new Date(iso));
}

export function shortSha(sha: string): string {
  return sha.slice(0, 7);
}

/** The purl's type, `pypi` in `pkg:pypi/django@4.2.0`. */
export function ecosystem(purl: string): string {
  return /^pkg:([^/]+)\//.exec(purl)?.[1] ?? "";
}

/** http and https only: references come from scanner reports, so a
 * `javascript:` URL in one would otherwise become a link that runs script. */
export function isWebUrl(href: string): boolean {
  try {
    return ["http:", "https:"].includes(new URL(href).protocol);
  } catch {
    return false;
  }
}
