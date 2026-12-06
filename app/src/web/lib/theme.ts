// The colour theme: light, dark, or whatever the system prefers. Kept in
// localStorage under THEME_KEY, which the script in index.html also reads to
// set the class before the first paint; the two must agree.

export type Theme = "light" | "dark" | "system";

export const THEME_KEY = "theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

export function storedTheme(): Theme {
  const value = localStorage.getItem(THEME_KEY);
  return value === "light" || value === "dark" ? value : "system";
}

/**
 * Sets the `dark` class on <html> for `theme` and saves the choice in
 * localStorage; "system" removes the saved key instead. Returns a function that
 * stops listening for changes to the system preference, which does nothing
 * unless `theme` is "system".
 */
export function applyTheme(theme: Theme): () => void {
  if (theme === "system") localStorage.removeItem(THEME_KEY);
  else localStorage.setItem(THEME_KEY, theme);
  const media = window.matchMedia(DARK_QUERY);
  const set = () =>
    document.documentElement.classList.toggle("dark", theme === "dark" || (theme === "system" && media.matches));
  set();
  if (theme !== "system") return () => {};
  media.addEventListener("change", set);
  return () => media.removeEventListener("change", set);
}
