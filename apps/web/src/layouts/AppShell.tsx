import React, { useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  LogOut,
  Menu,
  PauseCircle,
  PlayCircle,
  Shield,
  X,
} from "lucide-react";
import { AuthUser, UserRole } from "../api/client";
import { WsStatus } from "../api/useRealtime";
import { PortalBackground } from "../components/shared";

export interface NavTab {
  id: string;
  label: string;
  icon: React.ReactNode;
}

const PORTAL_META: Record<UserRole, { title: string; subtitle: string; badge: string }> = {
  admin: {
    title: "BANK ADMIN — Command Centre",
    subtitle: "Platform Governance, RBAC, Session Control & System Telemetry",
    badge: "NAVY / CYAN GOVERNANCE",
  },
  analyst: {
    title: "FRAUD ANALYST — Intelligence Lab",
    subtitle: "Isolation Forest Anomaly Detection, LOF/RF Comparison & Case Workbench",
    badge: "VIOLET / MAGENTA ML LAB",
  },
  customer: {
    title: "SENTINEL SECURE BANKING",
    subtitle: "Personal Account Protection, MFA & Transaction Verification",
    badge: "EMERALD / TEAL PORTAL",
  },
  forensics: {
    title: "CYBER FORENSICS — Threat Investigation Centre",
    subtitle: "Incident Response, Threat Simulation Lab & SHA-256 Chain of Custody",
    badge: "CRIMSON / GRAPHITE SOC",
  },
};

export function AppShell({
  user,
  tabs,
  activeTab,
  onTabChange,
  wsStatus,
  lastUpdated,
  onLogout,
  children,
}: {
  user: AuthUser;
  tabs: NavTab[];
  activeTab: string;
  onTabChange: (id: string) => void;
  wsStatus: WsStatus;
  lastUpdated: string | null;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const [motionPaused, setMotionPaused] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const reduceMotion = useReducedMotion();
  const meta = PORTAL_META[user.role];

  const wsBadgeColor =
    wsStatus === "connected"
      ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
      : wsStatus === "reconnecting"
      ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
      : "bg-red-500/20 text-red-300 border-red-500/40";

  return (
    <div
      data-portal={user.role}
      className={`min-h-screen bg-portal-bg text-portal-text ${motionPaused ? "motion-paused" : ""}`}
    >
      <PortalBackground portal={user.role} />

      {/* Top Prototype Disclaimer Bar */}
      <div className="relative z-20 border-b border-portal-border bg-black/55 px-4 py-1.5 text-center text-[11px] font-medium tracking-wide text-slate-300 backdrop-blur-md">
        <span className="mr-2 rounded bg-portal-accentSoft px-1.5 py-0.5 font-mono text-[10px] font-bold text-portal-accent">
          ACADEMIC PROTOTYPE
        </span>
        Synthetic banking data &amp; safe simulated cyber telemetry only. Anomaly scores signal deviation for human review — not proof of fraud.
      </div>

      <div className="relative z-10 flex min-h-[calc(100vh-30px)]">
        {/* Sidebar */}
        <aside
          className={`fixed inset-y-0 left-0 z-30 flex w-64 flex-col border-r border-portal-border bg-portal-surface/95 backdrop-blur-xl transition-transform lg:static lg:translate-x-0 ${
            mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <div className="flex items-center justify-between border-b border-portal-border px-4 py-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-portal-accentSoft text-portal-accent">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <div className="font-display text-sm font-bold tracking-wider text-portal-text">SENTINEL BANK</div>
                <div className="text-[10px] font-mono text-portal-accent">{meta.badge}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="rounded p-1 text-slate-400 hover:text-white lg:hidden"
              aria-label="Close navigation"
            >
              <X className="h-5 w-5" />
            </button>
          </div>

          <nav className="flex-1 space-y-1 p-3" aria-label="Portal Navigation">
            {tabs.map((tab) => {
              const active = tab.id === activeTab;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    onTabChange(tab.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-xs font-semibold transition-all ${
                    active
                      ? "border border-portal-accent/50 bg-portal-accentSoft text-portal-text shadow-sm"
                      : "text-slate-300 hover:bg-white/5 hover:text-white"
                  }`}
                >
                  <span className={active ? "text-portal-accent" : "text-slate-400"}>{tab.icon}</span>
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="border-t border-portal-border p-4">
            <div className="rounded-xl border border-portal-border bg-black/30 p-3 text-xs">
              <div className="font-semibold text-portal-text">{user.full_name}</div>
              <div className="mt-0.5 font-mono text-[11px] text-portal-muted">
                @{user.username} · role:{user.role}
              </div>
              <div className="mt-2 flex items-center justify-between text-[11px]">
                <span className="text-slate-400">MFA: {user.mfa_enabled ? "Enabled" : "Optional"}</span>
                <button
                  type="button"
                  onClick={onLogout}
                  className="inline-flex items-center gap-1 rounded-lg bg-red-500/20 px-2 py-1 font-semibold text-red-200 hover:bg-red-500/30"
                >
                  <LogOut className="h-3 w-3" />
                  Sign out
                </button>
              </div>
            </div>
          </div>
        </aside>

        {/* Main Workspace */}
        <div className="flex flex-1 flex-col min-w-0">
          <header className="flex flex-wrap items-center justify-between gap-3 border-b border-portal-border bg-portal-surface/70 px-5 py-3.5 backdrop-blur-md">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-lg border border-portal-border p-1.5 text-portal-text lg:hidden"
                aria-label="Open menu"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div>
                <h1 className="font-display text-lg font-bold text-portal-text">{meta.title}</h1>
                <p className="text-xs text-slate-400">{meta.subtitle}</p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-mono ${wsBadgeColor}`}>
                <Activity className="h-3.5 w-3.5" />
                <span>WS: {wsStatus.toUpperCase()}</span>
                {lastUpdated && (
                  <span className="hidden text-[10px] opacity-80 sm:inline">
                    ({new Date(lastUpdated).toLocaleTimeString()})
                  </span>
                )}
              </div>

              <button
                type="button"
                onClick={() => setMotionPaused((p) => !p)}
                className="inline-flex items-center gap-1.5 rounded-full border border-portal-border bg-black/30 px-2.5 py-1 text-[11px] text-slate-300 hover:border-portal-accent"
                title="Toggle ambient background motion"
              >
                {motionPaused ? <PlayCircle className="h-3.5 w-3.5" /> : <PauseCircle className="h-3.5 w-3.5" />}
                <span>{motionPaused ? "Resume FX" : "Pause FX"}</span>
              </button>
            </div>
          </header>

          <main className="flex-1 p-4 sm:p-6">
            <motion.div
              key={activeTab}
              initial={reduceMotion || motionPaused ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2 }}
              className="mx-auto max-w-[1440px] space-y-5"
            >
              {children}
            </motion.div>
          </main>
        </div>
      </div>
    </div>
  );
}
