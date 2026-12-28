"use client";

import { Moon, Sun } from "lucide-react";
import { useState } from "react";
import { PREF_MAX_AGE, THEME_COOKIE, type Area, type Theme } from "@/lib/prefs";

export function ThemeSwitch({ area, initial, labels }: { area: Area; initial: Theme; labels: { theme: string; light: string; dark: string } }) {
  const [theme, setTheme] = useState<Theme>(initial);
  function choose(next: Theme) {
    setTheme(next);
    document.documentElement.dataset.theme = next;
    document.cookie = `${THEME_COOKIE[area]}=${next}; Path=/; Max-Age=${PREF_MAX_AGE}; SameSite=Lax`;
  }
  const options: [Theme, string, typeof Sun][] = [
    ["light", labels.light, Sun],
    ["dark", labels.dark, Moon],
  ];
  return (
    <div className="switch" role="group" aria-label={labels.theme}>
      {options.map(([value, label, Icon]) => (
        <button key={value} type="button" aria-pressed={theme === value} onClick={() => choose(value)} title={label}>
          <Icon aria-hidden="true" focusable="false" size={14} strokeWidth={2.25} />
          <span className="visually-hidden">{label}</span>
        </button>
      ))}
    </div>
  );
}
