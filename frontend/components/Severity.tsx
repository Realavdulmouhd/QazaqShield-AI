import { CircleCheck, Diamond, Info, OctagonAlert, Square, TriangleAlert, type LucideIcon } from "lucide-react";
import type { Dict } from "@/lib/i18n";

export type Level = "info" | "low" | "medium" | "high" | "critical" | "resolved";

// Each level has its own shape as well as its own colour, so the level still reads
// in greyscale and for colour-blind users.
const SHAPE: Record<Level, LucideIcon> = {
  critical: OctagonAlert,
  high: TriangleAlert,
  medium: Diamond,
  low: Square,
  info: Info,
  resolved: CircleCheck,
};

export function isLevel(v: string): v is Level {
  return v in SHAPE;
}

export function Severity({ level, t, large }: { level: Level; t: Dict; large?: boolean }) {
  const Icon = SHAPE[level];
  return (
    <span className="sev" data-s={level} data-large={large || undefined}>
      <Icon aria-hidden="true" focusable="false" size={large ? 28 : 14} strokeWidth={2.25} />
      {t.sev[level]}
    </span>
  );
}
