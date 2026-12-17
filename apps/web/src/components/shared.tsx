import React, { useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  HelpCircle,
  Info,
  ShieldAlert,
} from "lucide-react";

export function formatINR(val: number | undefined | null): string {
  const num = Number(val ?? 0);
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    maximumFractionDigits: 2,
  }).format(num);
}

export function AlertPulse({
  active,
  children,
  className = "",
}: {
  active: boolean;
  children: React.ReactNode;
  className?: string;
}) {
  const reduceMotion = useReducedMotion();
  return (
    <motion.div
      animate={active && !reduceMotion ? { scale: [1, 1.015, 1] } : {}}
      transition={{ duration: 0.55, ease: "easeOut" }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export function RiskBadge({ band }: { band: string }) {
  const b = (band || "unknown").toLowerCase();
  const styles: Record<string, { cls: string; icon: React.ReactNode; label: string }> = {
    high: {
      cls: "bg-red-500/20 text-red-200 border-red-400/50",
      icon: <AlertOctagon className="h-3.5 w-3.5" />,
      label: "HIGH RISK",
    },
    critical: {
      cls: "bg-red-600/30 text-red-100 border-red-400",
      icon: <ShieldAlert className="h-3.5 w-3.5" />,
      label: "CRITICAL",
    },
    medium: {
      cls: "bg-amber-500/20 text-amber-200 border-amber-400/50",
      icon: <AlertTriangle className="h-3.5 w-3.5" />,
      label: "MEDIUM",
    },
    low: {
      cls: "bg-emerald-500/20 text-emerald-200 border-emerald-400/40",
      icon: <CheckCircle2 className="h-3.5 w-3.5" />,
      label: "LOW",
    },
    insufficient_data: {
      cls: "bg-slate-500/25 text-slate-200 border-slate-400/40",
      icon: <HelpCircle className="h-3.5 w-3.5" />,
      label: "INSUFFICIENT DATA",
    },
    scoring_unavailable: {
      cls: "bg-orange-500/20 text-orange-200 border-orange-400/50",
      icon: <Info className="h-3.5 w-3.5" />,
      label: "SCORING UNAVAILABLE",
    },
  };
  const cfg = styles[b] || {
    cls: "bg-slate-700/40 text-slate-200 border-slate-500/40",
    icon: <Info className="h-3.5 w-3.5" />,
    label: b.toUpperCase(),
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${cfg.cls}`}
    >
      {cfg.icon}
      {cfg.label}
    </span>
  );
}

export function MetricCard({
  label,
  value,
  subtext,
  icon,
  pulse = false,
}: {
  label: string;
  value: string | number;
  subtext?: string;
  icon?: React.ReactNode;
  pulse?: boolean;
}) {
  return (
    <AlertPulse active={pulse}>
      <div className="rounded-xl border border-portal-border bg-portal-surface p-4 backdrop-blur-md transition-colors hover:border-portal-accent/50">
        <div className="flex items-start justify-between gap-2">
          <span className="text-xs font-medium uppercase tracking-wider text-portal-muted">{label}</span>
          {icon && <div className="rounded-lg bg-portal-accentSoft p-1.5 text-portal-accent">{icon}</div>}
        </div>
        <div className="mt-2 font-display text-2xl font-bold text-portal-text">{value}</div>
        {subtext && <p className="mt-1 text-xs text-slate-400">{subtext}</p>}
      </div>
    </AlertPulse>
  );
}

export function EvidenceHash({ digest, label = "SHA-256" }: { digest: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(digest);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div className="inline-flex items-center gap-2 rounded-lg border border-portal-border bg-black/40 px-2.5 py-1 font-mono text-xs text-slate-200">
      <span className="text-portal-muted">{label}:</span>
      <span title={digest}>{digest.length > 24 ? `${digest.slice(0, 14)}...${digest.slice(-10)}` : digest}</span>
      <button
        type="button"
        onClick={copy}
        className="rounded p-0.5 text-portal-muted hover:text-portal-accent focus:outline-none focus:ring-1 focus:ring-portal-accent"
        aria-label="Copy SHA-256 hash"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-portal-border bg-portal-surface/40 p-8 text-center">
      <Info className="h-8 w-8 text-portal-muted" />
      <h4 className="mt-2 text-sm font-semibold text-portal-text">{title}</h4>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function ErrorPanel({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-500/40 bg-red-950/40 p-4 text-sm text-red-100"
    >
      <div className="flex items-center gap-2">
        <AlertOctagon className="h-5 w-5 text-red-400" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-red-400/50 bg-red-500/20 px-3 py-1 text-xs font-semibold hover:bg-red-500/30"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  danger = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-2xl border border-portal-border bg-slate-900 p-6 shadow-2xl">
        <h3 className="font-display text-lg font-bold text-white">{title}</h3>
        <p className="mt-2 text-sm text-slate-300">{message}</p>
        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-semibold text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`rounded-lg px-4 py-2 text-xs font-semibold text-white ${
              danger ? "bg-red-600 hover:bg-red-500" : "bg-cyan-600 hover:bg-cyan-500"
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function Timeline({
  items,
}: {
  items: Array<{ ts: string; source: string; event: string }>;
}) {
  if (!items.length) {
    return <EmptyState title="No timeline entries" description="Events will appear chronologically as telemetry arrives." />;
  }
  return (
    <ol className="relative space-y-3 border-l border-portal-border pl-4">
      {items.map((item, idx) => (
        <li key={idx} className="relative">
          <span className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-portal-accent bg-portal-bg" />
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-portal-muted">
            <span className="font-mono">{new Date(item.ts).toLocaleString()}</span>
            <span className="rounded bg-portal-accentSoft px-1.5 py-0.5 font-mono text-[10px] text-portal-accent">
              {item.source}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-slate-200">{item.event}</p>
        </li>
      ))}
    </ol>
  );
}

export function DataTable<T = any>({
  columns,
  rows,
  keyFn,
  emptyTitle = "No records found",
  emptyDesc = "Adjust your filters or trigger a simulated event.",
  onRowClick,
}: {
  columns: Array<{ header: string; render: (row: T) => React.ReactNode; className?: string }>;
  rows: T[];
  keyFn: (row: T) => string;
  emptyTitle?: string;
  emptyDesc?: string;
  onRowClick?: (row: T) => void;
}) {
  if (!rows.length) {
    return <EmptyState title={emptyTitle} description={emptyDesc} />;
  }
  return (
    <div className="overflow-x-auto rounded-xl border border-portal-border bg-portal-surface">
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr className="border-b border-portal-border bg-black/25 text-[11px] uppercase tracking-wider text-portal-muted">
            {columns.map((c, idx) => (
              <th key={idx} className={`px-3.5 py-2.5 font-semibold ${c.className || ""}`}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-portal-border/50">
          {rows.map((r) => (
            <tr
              key={keyFn(r)}
              onClick={onRowClick ? () => onRowClick(r) : undefined}
              tabIndex={onRowClick ? 0 : undefined}
              onKeyDown={
                onRowClick
                  ? (e) => {
                      if (e.key === "Enter" || e.key === " ") onRowClick(r);
                    }
                  : undefined
              }
              className={`transition-colors hover:bg-portal-accentSoft/40 ${
                onRowClick ? "cursor-pointer focus:bg-portal-accentSoft/60 focus:outline-none" : ""
              }`}
            >
              {columns.map((c, idx) => (
                <td key={idx} className={`px-3.5 py-2.5 text-slate-200 ${c.className || ""}`}>
                  {c.render(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function PortalBackground({ portal }: { portal: "auth" | "admin" | "analyst" | "customer" | "forensics" }) {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
      {portal === "admin" && (
        <>
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,rgba(34,211,238,0.16),transparent_55%),radial-gradient(ellipse_at_bottom_left,rgba(37,99,235,0.18),transparent_60%)]" />
          <svg className="animate-ambient-drift absolute inset-0 h-full w-full opacity-20" viewBox="0 0 1200 800">
            <g stroke="#22d3ee" strokeWidth="0.7" fill="none">
              <circle cx="220" cy="210" r="140" strokeDasharray="4 6" />
              <circle cx="920" cy="480" r="210" strokeDasharray="5 8" />
              <path d="M220 210 L560 320 L920 480 M560 320 L780 140 M220 210 L140 590" />
            </g>
            <g fill="#22d3ee">
              <circle cx="220" cy="210" r="4" />
              <circle cx="560" cy="320" r="5" />
              <circle cx="920" cy="480" r="4" />
              <circle cx="780" cy="140" r="3" />
            </g>
          </svg>
        </>
      )}

      {portal === "analyst" && (
        <>
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_left,rgba(217,70,239,0.16),transparent_55%),radial-gradient(ellipse_at_bottom_right,rgba(139,92,246,0.18),transparent_60%)]" />
          <svg className="animate-ambient-drift absolute inset-0 h-full w-full opacity-20" viewBox="0 0 1200 800">
            <g stroke="#e879f9" strokeWidth="0.8" fill="none">
              <path d="M120 180 Q 420 80, 680 340 T 1120 240" />
              <path d="M80 540 Q 460 360, 740 580 T 1160 440" />
              <line x1="310" y1="150" x2="480" y2="480" strokeDasharray="3 5" />
              <line x1="680" y1="340" x2="740" y2="580" strokeDasharray="3 5" />
            </g>
          </svg>
        </>
      )}

      {portal === "customer" && (
        <>
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,rgba(16,185,129,0.17),transparent_60%),radial-gradient(ellipse_at_bottom_right,rgba(20,184,166,0.15),transparent_55%)]" />
          <svg className="animate-ambient-drift absolute inset-0 h-full w-full opacity-15" viewBox="0 0 1200 800">
            <path
              d="M0 520 C 300 420, 600 620, 1200 480 L 1200 800 L 0 800 Z"
              fill="rgba(16, 185, 129, 0.14)"
            />
            <path
              d="M0 600 C 360 520, 780 680, 1200 560 L 1200 800 L 0 800 Z"
              fill="rgba(20, 184, 166, 0.12)"
            />
          </svg>
        </>
      )}

      {portal === "forensics" && (
        <>
          <div className="absolute inset-0 bg-[radial-gradient(circle_at_75%_20%,rgba(239,68,68,0.16),transparent_50%)]" />
          <div
            className="absolute inset-0 opacity-20"
            style={{
              backgroundImage:
                "linear-gradient(to right, rgba(239,68,68,0.16) 1px, transparent 1px), linear-gradient(to bottom, rgba(239,68,68,0.16) 1px, transparent 1px)",
              backgroundSize: "48px 48px",
            }}
          />
          <div className="pointer-events-none absolute -right-24 -top-24 h-96 w-96 rounded-full border border-red-500/20">
            <div className="animate-radar-sweep h-full w-full rounded-full bg-[conic-gradient(from_0deg,rgba(239,68,68,0.22),transparent_65deg)]" />
          </div>
        </>
      )}

      {portal === "auth" && (
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,rgba(56,189,248,0.12),transparent_65%)]" />
      )}
    </div>
  );
}
