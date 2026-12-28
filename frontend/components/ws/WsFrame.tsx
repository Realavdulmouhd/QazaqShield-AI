"use client";

import {
  Activity, FolderOpen, Gauge, Languages, LayoutDashboard, Menu, Network, PanelLeftClose, PanelLeftOpen,
  ScanSearch, ScrollText, Settings, Fingerprint, X, type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Role } from "@/lib/access";
import type { Locale } from "@/lib/i18n";
import type { WsDict } from "@/lib/i18n-ws";
import { PREF_MAX_AGE, SIDEBAR_COOKIE } from "@/lib/prefs";
import { Lockup, MonoMark } from "../Logo";

type Item = [seg: string, label: string, icon: LucideIcon];

function groups(t: WsDict, role: Role): [string, Item[]][] {
  const out: [string, Item[]][] = [
    [t.nav.overview, [["", t.nav.overview, LayoutDashboard]]],
    [t.nav.investigate, [["scans", t.nav.scans, ScanSearch], ["cases", t.nav.cases, FolderOpen], ["indicators", t.nav.indicators, Fingerprint], ["campaigns", t.nav.campaigns, Network]]],
    [t.nav.model, [["model", t.nav.performance, Gauge], ["languages", t.nav.languages, Languages]]],
  ];
  const adminItems: Item[] = role === "admin" ? [["audit", t.nav.audit, ScrollText], ["health", t.nav.health, Activity]] : [];
  out.push([t.nav.admin, [...adminItems, ["settings", t.nav.settings, Settings]]]);
  return out;
}

/** The workspace frame: a sidebar that collapses to icons on wide screens and becomes
 * a drawer on phones, around the server-rendered top bar and page. */
export function WsFrame({ locale, t, role, collapsed: initial, top, children }: {
  locale: Locale; t: WsDict; role: Role; collapsed: boolean; top: React.ReactNode; children: React.ReactNode;
}) {
  const path = usePathname() ?? "";
  const base = `/${locale}/workspace`;
  const rest = path.startsWith(base) ? path.slice(base.length).split("/")[1] ?? "" : "";
  const [collapsed, setCollapsed] = useState(initial);
  const [drawer, setDrawer] = useState(false);
  const side = useRef<HTMLElement>(null);
  const opener = useRef<HTMLButtonElement>(null);

  const refocus = useRef(false);

  const close = useCallback(() => {
    refocus.current = true;
    setDrawer(false);
  }, []);

  useEffect(() => setDrawer(false), [path]);
  // The opener sits in the inert page until the drawer has closed, so focus moves back
  // after that render, not inside close().
  useEffect(() => {
    if (drawer || !refocus.current) return;
    refocus.current = false;
    opener.current?.focus();
  }, [drawer]);
  useEffect(() => {
    if (!drawer) return;
    side.current?.querySelector<HTMLElement>("a, button")?.focus();
    // The page behind is inert while the drawer is open, so Tab has to wrap here.
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") return close();
      if (e.key !== "Tab" || !side.current) return;
      const stops = [...side.current.querySelectorAll<HTMLElement>("a, button")];
      const first = stops[0];
      const last = stops[stops.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [drawer, close]);

  function toggle() {
    const next = !collapsed;
    setCollapsed(next);
    document.cookie = `${SIDEBAR_COOKIE}=${next ? "1" : "0"}; Path=/; Max-Age=${PREF_MAX_AGE}; SameSite=Lax`;
  }

  return (
    <div className="ws" data-collapsed={collapsed} data-drawer={drawer ? "open" : "closed"}>
      <aside className="ws-side" ref={side} id="ws-side" aria-label={t.nav.label} role={drawer ? "dialog" : undefined} aria-modal={drawer || undefined}>
        <div className="ws-side__brand">
          <Link href={base} aria-label={collapsed ? "QazaqShield" : undefined}>
            {collapsed ? <MonoMark size={22} /> : <Lockup />}
          </Link>
        </div>
        <nav className="ws-nav" aria-label={t.nav.label}>
          {groups(t, role).map(([label, items]) => (
            <div className="ws-nav__group" key={label} role="group" aria-label={label}>
              {items.length > 1 || label !== items[0]![1] ? <span className="label" aria-hidden="true">{label}</span> : null}
              {items.map(([seg, text, Icon]) => (
                <Link key={seg} href={seg ? `${base}/${seg}` : base} aria-current={rest === seg ? "page" : undefined} title={collapsed ? text : undefined}>
                  <Icon aria-hidden="true" focusable="false" size={18} strokeWidth={2} />
                  <span className="ws-nav__text">{text}</span>
                </Link>
              ))}
            </div>
          ))}
        </nav>
        <div className="ws-side__foot">
          <button type="button" className="ws-icon-btn ws-side__collapse" onClick={toggle} aria-pressed={collapsed} aria-label={collapsed ? t.nav.expand : t.nav.collapse} title={collapsed ? t.nav.expand : t.nav.collapse}>
            {collapsed ? <PanelLeftOpen aria-hidden="true" size={18} /> : <PanelLeftClose aria-hidden="true" size={18} />}
          </button>
          {drawer ? (
            <button type="button" className="ws-icon-btn" onClick={close} aria-label={t.nav.close}>
              <X aria-hidden="true" size={18} />
            </button>
          ) : null}
        </div>
      </aside>
      {drawer ? <button type="button" className="ws-scrim" aria-label={t.nav.close} tabIndex={-1} onClick={close} /> : null}
      <div className="ws-main" inert={drawer || undefined}>
        <header className="ws-top">
          <button ref={opener} type="button" className="ws-icon-btn ws-top__menu" onClick={() => setDrawer(true)} aria-expanded={drawer} aria-controls="ws-side" aria-label={t.nav.open}>
            <Menu aria-hidden="true" size={18} />
          </button>
          <Link className="ws-top__mark" href={base} aria-label="QazaqShield">
            <MonoMark size={22} />
          </Link>
          {top}
        </header>
        {children}
      </div>
    </div>
  );
}
