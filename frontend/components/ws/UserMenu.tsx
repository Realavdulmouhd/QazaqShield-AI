"use client";

import { useRef, type ReactNode } from "react";

// A native <details> stays open on Escape and on a click elsewhere; a menu should not.
export function UserMenu({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDetailsElement>(null);
  function shut(refocus: boolean) {
    if (!box.current?.open) return;
    box.current.open = false;
    if (refocus) box.current.querySelector("summary")?.focus();
  }
  return (
    <details
      className="ws-user"
      ref={box}
      onKeyDown={(e) => { if (e.key === "Escape") shut(true); }}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) shut(false); }}
    >
      {children}
    </details>
  );
}
