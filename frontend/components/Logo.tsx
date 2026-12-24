/** The lockup in both themes. CSS shows the one that matches data-theme, so a theme
 * switch needs no re-render. 148 px wide keeps it above the 140 px minimum. */
export function Lockup() {
  return (
    <>
      <img className="lockup lockup--light" src="/brand/lockup-on-light.svg" alt="QazaqShield" width={148} height={35} />
      <img className="lockup lockup--dark" src="/brand/lockup-on-dark.svg" alt="QazaqShield" width={148} height={35} />
    </>
  );
}

/** The one-colour mark for places under 24 px and the collapsed sidebar. */
export function MonoMark({ size = 20 }: { size?: number }) {
  return (
    <>
      <img className="mono-mark mono-mark--light" src="/brand/mark-mono-navy.svg" alt="" width={size} height={size} />
      <img className="mono-mark mono-mark--dark" src="/brand/mark-mono-white.svg" alt="" width={size} height={size} />
    </>
  );
}
