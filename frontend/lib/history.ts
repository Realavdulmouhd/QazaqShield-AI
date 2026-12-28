/** Browser-only scan history. Holds result summaries, never message text or URLs. */
export interface HistoryItem {
  id: string;
  kind: "message" | "url";
  risk_level: string;
  category: string;
  language: string;
  created_at: string;
}

const KEY = "qs.history.v1";
const MAX = 100;

export function readHistory(): HistoryItem[] {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? "[]") as unknown;
    return Array.isArray(raw) ? (raw as HistoryItem[]).slice(0, MAX) : [];
  } catch {
    return [];
  }
}

export function addHistory(item: HistoryItem): void {
  try {
    localStorage.setItem(KEY, JSON.stringify([item, ...readHistory()].slice(0, MAX)));
  } catch {
    /* storage full or disabled: history is optional */
  }
}

export function clearHistory(): void {
  try {
    localStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
}
