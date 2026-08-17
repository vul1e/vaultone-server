//! Shared UI primitives: Modal, Button, Field/Input, Toast, EmptyState,
//! SecurityScore ring, StatCard.

import { useEffect, useState } from "react";
import { X, Check, AlertCircle } from "lucide-react";

/* ---------- Button ---------- */
export function Btn({
  children,
  variant = "ghost",
  size = "md",
  className = "",
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost" | "danger";
  size?: "sm" | "md";
}) {
  const cls = [
    "btn",
    variant === "primary" ? "btn-primary" : "",
    variant === "danger" ? "btn-danger" : "",
    size === "sm" ? "btn-sm" : "",
    className,
  ].filter(Boolean).join(" ");
  return <button className={cls} {...rest}>{children}</button>;
}

/* ---------- Field ---------- */
export function Field({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <label className="block mb-3">
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="text-2xs text-dim mt-1 block">{hint}</span>}
    </label>
  );
}

/* ---------- Modal ---------- */
export function Modal({
  title,
  onClose,
  children,
  footer,
  width = 440,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
  width?: number;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal" style={{ maxWidth: width }} onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span style={{ fontWeight: 600 }}>{title}</span>
          <button className="icon-btn" onClick={onClose}><X size={16} /></button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

/* ---------- Confirm ---------- */
export function ConfirmModal({
  title,
  message,
  confirmLabel = "Delete",
  onConfirm,
  onClose,
}: {
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal
      title={title}
      onClose={onClose}
      width={380}
      footer={
        <>
          <Btn onClick={onClose}>Cancel</Btn>
          <Btn variant="danger" onClick={() => { onConfirm(); onClose(); }}>{confirmLabel}</Btn>
        </>
      }
    >
      <p className="text-sm text-muted">{message}</p>
    </Modal>
  );
}

/* ---------- Toast system ---------- */
interface Toast { id: number; text: string; kind: "ok" | "error"; }
let toastSeq = 0;
let pushToast: ((t: Omit<Toast, "id">) => void) | null = null;

export function toast(text: string, kind: "ok" | "error" = "ok") {
  pushToast?.({ text, kind });
}

export function Toaster() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  useEffect(() => {
    pushToast = (t) => {
      const id = ++toastSeq;
      setToasts((prev) => [...prev, { ...t, id }]);
      setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), 3200);
    };
    return () => { pushToast = null; };
  }, []);
  return (
    <div className="toast-wrap">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind === "error" ? "toast-error" : "toast-ok"}`}>
          {t.kind === "error" ? <AlertCircle size={15} /> : <Check size={15} />}
          {t.text}
        </div>
      ))}
    </div>
  );
}

/* ---------- Empty state ---------- */
export function Empty({ icon, title, sub, action }: { icon: React.ReactNode; title: string; sub?: string; action?: React.ReactNode }) {
  return (
    <div className="empty">
      <div style={{ display: "grid", justifyItems: "center", gap: "0.5rem" }}>
        <div style={{ color: "var(--dim)" }}>{icon}</div>
        <div className="text-sm" style={{ color: "var(--muted)", fontWeight: 500 }}>{title}</div>
        {sub && <div className="text-2xs" style={{ maxWidth: 260 }}>{sub}</div>}
        {action && <div style={{ marginTop: "0.75rem" }}>{action}</div>}
      </div>
    </div>
  );
}

/* ---------- Security score ring ---------- */
export function SecurityScore({ score }: { score: number }) {
  const size = 96;
  const stroke = 8;
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score));
  const color = pct >= 75 ? "#34d399" : pct >= 45 ? "#fbbf24" : "#f87171";
  return (
    <div className="ring-wrap" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: "rotate(-90deg)" }}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth={stroke} />
        <circle
          cx={size / 2} cy={size / 2} r={r} fill="none"
          stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={`${(pct / 100) * circ} ${circ}`}
          style={{ transition: "stroke-dasharray 0.6s ease" }}
        />
      </svg>
      <span className="ring-value" style={{ fontSize: 26 }}>{pct}</span>
    </div>
  );
}

/* ---------- Stat card ---------- */
export function Stat({ value, label }: { value: React.ReactNode; label: string }) {
  return (
    <div className="card stat-card">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

/* ---------- Avatar dot ---------- */
const AVATAR_COLORS = ["#e4e4e7", "#a1a1aa", "#71717a", "#52525b", "#3f3f46", "#27272a"];
export function Avatar({ name }: { name: string }) {
  const hash = [...name].reduce((a, c) => a + c.charCodeAt(0), 0);
  const color = AVATAR_COLORS[hash % AVATAR_COLORS.length];
  return (
    <div className="item-avatar" style={{ background: `${color}22`, color }}>
      {name.slice(0, 1).toUpperCase()}
    </div>
  );
}
