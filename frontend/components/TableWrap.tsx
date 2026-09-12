/** A horizontally scrollable table area. It is focusable so keyboard users can
 * scroll it, and named so screen readers announce what the region holds. */
export function TableWrap({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}
