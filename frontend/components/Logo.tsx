/**
 * QazaqShield mark: a shield outline that doubles as the bowl of a Q, with the Q's
 * tail on the 45-degree diagonal crossing the lower right edge. Drawn on a 32-unit
 * grid with 3-unit strokes; the same geometry as public/brand/mark.svg.
 */
export function LogoMark({ className, title }: { className?: string; title?: string }) {
  return (
    <svg className={className} viewBox="0 0 32 32" role={title ? "img" : undefined} aria-hidden={title ? undefined : true} aria-label={title}>
      <g fill="none" stroke="currentColor" strokeWidth="3">
        <path d="M7 5.5H25V15C25 21 21 25.5 16 27.5C11 25.5 7 21 7 15Z" />
        <path d="M17.5 18.5L26.5 27.5" />
      </g>
    </svg>
  );
}
