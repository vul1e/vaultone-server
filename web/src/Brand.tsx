import vuloneLogo from "./vulone-logo.svg";

export function Brand({ size = 20, withWord = true }: { size?: number; withWord?: boolean }) {
  return (
    <span className="brand-lockup">
      <img
        src={vuloneLogo}
        alt="VULONE"
        className="brand-mark"
        style={{ height: Math.round(size * 0.72) }}
        draggable={false}
      />
      {withWord && (
        <span className="brand-word" style={{ fontSize: Math.round(size * 0.56) }}>
          VAULT<span className="brand-accent">ONE</span>
        </span>
      )}
    </span>
  );
}

/** The site's concentric rings, faint, as an auth-screen background. */
export function Rings() {
  const sizes = [520, 760, 1000, 1240, 1480, 1720, 1960];
  return (
    <div className="auth-bg">
      {sizes.map((s, i) => (
        <div key={i} className="ring" style={{ width: s, height: s }} />
      ))}
    </div>
  );
}
