import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Database,
  FileSearch,
  Globe2,
  Key,
  LayoutDashboard,
  Lock,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  Sliders,
  Trash2,
  UserCog,
  Users,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, AuthUser } from "../../api/client";
import { useRealtime } from "../../api/useRealtime";
import {
  ConfirmDialog,
  DataTable,
  ErrorPanel,
  MetricCard,
  RiskBadge,
  formatINR,
} from "../../components/shared";
import { AppShell, NavTab } from "../../layouts/AppShell";

const ADMIN_TABS: NavTab[] = [
  { id: "executive", label: "Executive & Live Feed", icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: "governance", label: "Users, Customers & RBAC", icon: <Users className="h-4 w-4" /> },
  { id: "sessions", label: "Logins, MFA, Sessions & IPs", icon: <Lock className="h-4 w-4" /> },
  { id: "platform", label: "Health, ML, Audit & Controls", icon: <Server className="h-4 w-4" /> },
];

export function AdminPortal({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [tab, setTab] = useState("executive");
  const [windowRange, setWindowRange] = useState<"1h" | "24h" | "7d" | "30d">("24h");
  const [overview, setOverview] = useState<any>(null);
  const [txFeed, setTxFeed] = useState<any[]>([]);
  const [users, setUsers] = useState<any[]>([]);
  const [customers, setCustomers] = useState<any[]>([]);
  const [rbac, setRbac] = useState<any>(null);
  const [selectedRbacRole, setSelectedRbacRole] = useState("analyst");
  const [sessions, setSessions] = useState<any[]>([]);
  const [logins, setLogins] = useState<any[]>([]);
  const [onlyFailedLogins, setOnlyFailedLogins] = useState(false);
  const [suspiciousIps, setSuspiciousIps] = useState<any[]>([]);
  const [models, setModels] = useState<any>(null);
  const [settings, setSettings] = useState<any>(null);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pulseHigh, setPulseHigh] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{ title: string; msg: string; fn: () => void } | null>(null);

  // New user form
  const [newUser, setNewUser] = useState({ username: "", email: "", full_name: "", role: "analyst", password: "AnalystPass!2026" });

  const loadData = useCallback(async () => {
    try {
      setError(null);
      const [ov, txs, us, cu, rb, se, lg, ips, md, st, au] = await Promise.all([
        api.get(`/api/v1/admin/overview?window=${windowRange}`),
        api.get("/api/v1/transactions?page=1&page_size=15"),
        api.get("/api/v1/admin/users"),
        api.get("/api/v1/admin/customers"),
        api.get("/api/v1/admin/rbac-matrix"),
        api.get("/api/v1/admin/sessions"),
        api.get(`/api/v1/admin/logins?only_failed=${onlyFailedLogins}`),
        api.get("/api/v1/admin/suspicious-ips"),
        api.get("/api/v1/admin/models"),
        api.get("/api/v1/admin/settings"),
        api.get(`/api/v1/admin/audit?action=${encodeURIComponent(auditFilter)}`),
      ]);
      setOverview(ov);
      setTxFeed(txs.items || []);
      setUsers(us);
      setCustomers(cu);
      setRbac(rb);
      setSessions(se);
      setLogins(lg);
      setSuspiciousIps(ips);
      setModels(md);
      setSettings(st);
      setAuditLogs(au);
    } catch (err: any) {
      setError(err.message || "Failed to load admin telemetry");
    }
  }, [windowRange, onlyFailedLogins, auditFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const { status: wsStatus, lastUpdated } = useRealtime(true, (ev) => {
    if (ev.payload?.risk_band === "high") {
      setPulseHigh(true);
      setTimeout(() => setPulseHigh(false), 900);
    }
    loadData();
  });

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post("/api/v1/admin/users", newUser);
      setNewUser({ username: "", email: "", full_name: "", role: "analyst", password: "AnalystPass!2026" });
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const toggleCapability = async (cap: string) => {
    if (!rbac) return;
    const current: string[] = rbac.matrix[selectedRbacRole] || [];
    const next = current.includes(cap) ? current.filter((c) => c !== cap) : [...current, cap];
    try {
      await api.put("/api/v1/admin/rbac-matrix", {
        role_name: selectedRbacRole,
        capabilities: next,
        reason: `Admin matrix edit for ${selectedRbacRole}`,
      });
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const updateSettingsSection = async (patch: Record<string, any>, reason: string) => {
    try {
      await api.put("/api/v1/admin/settings", { ...patch, reason });
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <AppShell
      user={user}
      tabs={ADMIN_TABS}
      activeTab={tab}
      onTabChange={setTab}
      wsStatus={wsStatus}
      lastUpdated={lastUpdated}
      onLogout={onLogout}
    >
      {error && <ErrorPanel message={error} onRetry={loadData} />}

      {tab === "executive" && overview && (
        <div className="space-y-5">
          {/* Window & Freshness Header */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-portal-border bg-portal-surface p-3.5">
            <div className="text-xs text-slate-300">
              <span className="font-semibold text-cyan-300">Window:</span> {overview.window} ({overview.timezone}) ·{" "}
              <span className="text-slate-400">Updated {new Date(overview.freshness_timestamp).toLocaleTimeString()}</span>
            </div>
            <div className="flex items-center gap-1.5">
              {(["1h", "24h", "7d", "30d"] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setWindowRange(w)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${
                    windowRange === w ? "bg-cyan-500 text-slate-950" : "bg-black/30 text-slate-300 hover:bg-white/10"
                  }`}
                >
                  {w}
                </button>
              ))}
              <button
                type="button"
                onClick={loadData}
                className="ml-2 inline-flex items-center gap-1 rounded-lg border border-portal-border px-2.5 py-1 text-xs text-cyan-200 hover:bg-cyan-500/10"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
            </div>
          </div>

          {/* KPI Cards (Features 1, 2, 4, 9, 10, 12) */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <MetricCard
              label="Total Transactions"
              value={overview.kpis.total_transactions}
              subtext={`${overview.kpis.window_transactions} in ${overview.window} (${overview.kpis.unique_customers_transacting} unique customers)`}
              icon={<Activity className="h-4 w-4" />}
            />
            <MetricCard
              label="Transaction Volume"
              value={formatINR(overview.kpis.window_volume_inr)}
              subtext={`Simulated window (${overview.window})`}
              icon={<Globe2 className="h-4 w-4" />}
            />
            <MetricCard
              label="Flagged Alerts / Incidents"
              value={`${overview.kpis.flagged_alerts_open} / ${overview.kpis.confirmed_or_active_incidents}`}
              subtext="Open triage alerts vs forensic incidents"
              icon={<ShieldAlert className="h-4 w-4" />}
              pulse={pulseHigh}
            />
            <MetricCard
              label="Active Sessions / Failed Logins"
              value={`${overview.kpis.active_sessions} / ${overview.kpis.failed_logins_recorded}`}
              subtext="Server-tracked sessions & failed auth attempts"
              icon={<Key className="h-4 w-4" />}
            />
          </div>

          {/* Charts + Global Transaction Flow Map (Features 2, 5) */}
          <div className="grid gap-5 lg:grid-cols-3">
            <div className="rounded-xl border border-portal-border bg-portal-surface p-4 lg:col-span-2">
              <h3 className="font-display text-sm font-bold text-cyan-200">Transaction Volume &amp; Count Over Time</h3>
              <div className="mt-3 h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={overview.volume_series}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(34,211,238,0.12)" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: "#94a3b8" }} />
                    <YAxis tick={{ fontSize: 10, fill: "#94a3b8" }} />
                    <Tooltip contentStyle={{ backgroundColor: "#091630", borderColor: "#22d3ee", fontSize: 12 }} />
                    <Area type="monotone" dataKey="volume_inr" stroke="#22d3ee" fill="rgba(34,211,238,0.22)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-portal-border bg-portal-surface p-4">
              <h3 className="font-display text-sm font-bold text-cyan-200">Fraud-Risk Band Distribution</h3>
              <div className="mt-3 h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={overview.risk_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(34,211,238,0.12)" />
                    <XAxis dataKey="band" tick={{ fontSize: 10, fill: "#94a3b8" }} />
                    <YAxis tick={{ fontSize: 10, fill: "#94a3b8" }} />
                    <Tooltip contentStyle={{ backgroundColor: "#091630", borderColor: "#22d3ee", fontSize: 12 }} />
                    <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Live Real-Time Transaction Feed (Feature 3) */}
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="font-display text-sm font-bold text-cyan-200">
                Real-Time Transaction Feed (WebSocket + Database Backed)
              </h3>
              <span className="font-mono text-[11px] text-slate-400">Showing latest 15 synthetic records</span>
            </div>
            <DataTable
              keyFn={(r) => r.transaction_id}
              rows={txFeed}
              columns={[
                { header: "Event ID", render: (r) => <span className="font-mono text-cyan-300">{r.source_event_id}</span> },
                { header: "Customer", render: (r) => r.customer_code },
                { header: "Amount", render: (r) => <span className="font-semibold">{formatINR(r.amount_inr)}</span> },
                { header: "Channel", render: (r) => r.channel },
                { header: "Region", render: (r) => r.location_bucket || "N/A" },
                { header: "Risk Band", render: (r) => <RiskBadge band={r.risk_band} /> },
                { header: "Score", render: (r) => <span className="font-mono">{r.combined_risk_score.toFixed(3)}</span> },
                { header: "Status", render: (r) => <span className="uppercase text-[11px]">{r.status}</span> },
              ]}
            />
          </div>
        </div>
      )}

      {tab === "governance" && (
        <div className="space-y-6">
          {/* Analyst & Staff Account Creation (Feature 8) */}
          <div className="rounded-xl border border-portal-border bg-portal-surface p-4">
            <h3 className="flex items-center gap-2 font-display text-sm font-bold text-cyan-200">
              <Plus className="h-4 w-4" /> Create Staff / Analyst / Forensics Account
            </h3>
            <form onSubmit={handleCreateUser} className="mt-3 grid gap-3 sm:grid-cols-5">
              <input
                placeholder="Username"
                value={newUser.username}
                onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
                required
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-2 text-xs text-white"
              />
              <input
                type="email"
                placeholder="Email"
                value={newUser.email}
                onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                required
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-2 text-xs text-white"
              />
              <input
                placeholder="Full Name"
                value={newUser.full_name}
                onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
                required
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-2 text-xs text-white"
              />
              <select
                value={newUser.role}
                onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-2 text-xs text-white"
              >
                <option value="analyst">analyst</option>
                <option value="forensics">forensics</option>
                <option value="admin">admin</option>
                <option value="customer">customer</option>
              </select>
              <button
                type="submit"
                className="rounded-lg bg-cyan-500 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400"
              >
                Create User
              </button>
            </form>
          </div>

          {/* User & Analyst Account Management (Features 7, 8) */}
          <div>
            <h3 className="mb-2 font-display text-sm font-bold text-cyan-200">Platform Users &amp; Role Assignments</h3>
            <DataTable
              keyFn={(u) => u.user_id}
              rows={users}
              columns={[
                { header: "Username", render: (u) => <span className="font-mono text-cyan-300">@{u.username}</span> },
                { header: "Full Name", render: (u) => u.full_name },
                {
                  header: "Role",
                  render: (u) => (
                    <select
                      value={u.role}
                      onChange={(e) => {
                        const nextRole = e.target.value;
                        setConfirmAction({
                          title: "Confirm Role Change",
                          msg: `Change @${u.username} from '${u.role}' to '${nextRole}'? Active sessions will be revoked.`,
                          fn: async () => {
                            await api.patch(`/api/v1/admin/users/${u.user_id}/role`, {
                              role: nextRole,
                              reason: "Admin console update",
                            });
                            setConfirmAction(null);
                            loadData();
                          },
                        });
                      }}
                      className="rounded border border-portal-border bg-black/40 px-2 py-1 text-xs"
                    >
                      <option value="admin">admin</option>
                      <option value="analyst">analyst</option>
                      <option value="forensics">forensics</option>
                      <option value="customer">customer</option>
                    </select>
                  ),
                },
                { header: "MFA", render: (u) => (u.mfa_enabled ? "Enabled" : "Off") },
                { header: "Failed Attempts", render: (u) => u.failed_login_attempts },
                {
                  header: "Account Status",
                  render: (u) => (
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await api.patch(`/api/v1/admin/users/${u.user_id}/status`, {
                            is_active: !u.is_active,
                            reason: "Admin status toggle",
                          });
                          loadData();
                        } catch (err: any) {
                          setError(err.message);
                        }
                      }}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                        u.is_active ? "bg-emerald-500/20 text-emerald-200" : "bg-red-500/20 text-red-200"
                      }`}
                    >
                      {u.is_active ? "Active (Disable)" : "Disabled (Enable)"}
                    </button>
                  ),
                },
              ]}
            />
          </div>

          {/* Customer Account Management (Feature 6) */}
          <div>
            <h3 className="mb-2 font-display text-sm font-bold text-cyan-200">Synthetic Customer Account Governance</h3>
            <DataTable
              keyFn={(c) => c.customer_id}
              rows={customers}
              columns={[
                { header: "Customer Code", render: (c) => <span className="font-mono">{c.customer_code}</span> },
                { header: "Name", render: (c) => c.full_name },
                { header: "Region", render: (c) => c.home_region },
                { header: "Daily Limit", render: (c) => formatINR(c.daily_limit_inr) },
                {
                  header: "Simulated Account Status",
                  render: (c) => (
                    <select
                      value={c.status}
                      onChange={async (e) => {
                        await api.patch(`/api/v1/admin/customers/${c.customer_id}/status`, {
                          status: e.target.value,
                          reason: "Admin account governance update",
                        });
                        loadData();
                      }}
                      className="rounded border border-portal-border bg-black/40 px-2 py-1 text-xs"
                    >
                      <option value="active">active</option>
                      <option value="protected_review">protected_review</option>
                      <option value="frozen_sim">frozen_sim</option>
                    </select>
                  ),
                },
              ]}
            />
          </div>

          {/* Role & Permission Matrix (Feature 7) */}
          {rbac && (
            <div className="rounded-xl border border-portal-border bg-portal-surface p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 font-display text-sm font-bold text-cyan-200">
                  <UserCog className="h-4 w-4" /> Role &amp; Permission Capability Matrix
                </h3>
                <div className="flex gap-1.5">
                  {["admin", "analyst", "forensics", "customer"].map((r) => (
                    <button
                      key={r}
                      type="button"
                      onClick={() => setSelectedRbacRole(r)}
                      className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${
                        selectedRbacRole === r ? "bg-cyan-500 text-slate-950" : "bg-black/40 text-slate-300"
                      }`}
                    >
                      {r}
                    </button>
                  ))}
                </div>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-3 lg:grid-cols-4">
                {rbac.all_capabilities.map((cap: string) => {
                  const enabled = (rbac.matrix[selectedRbacRole] || []).includes(cap);
                  return (
                    <label
                      key={cap}
                      className={`flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs ${
                        enabled ? "border-cyan-400/50 bg-cyan-500/15 text-cyan-100" : "border-slate-700 bg-black/30 text-slate-400"
                      }`}
                    >
                      <input type="checkbox" checked={enabled} onChange={() => toggleCapability(cap)} />
                      <span className="font-mono text-[11px]">{cap}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "sessions" && (
        <div className="space-y-6">
          {/* Active Session Monitoring & Revocation (Feature 12) */}
          <div>
            <h3 className="mb-2 font-display text-sm font-bold text-cyan-200">Active Server Sessions &amp; Revocation</h3>
            <DataTable
              keyFn={(s) => s.session_id}
              rows={sessions}
              columns={[
                { header: "User", render: (s) => <span className="font-mono">@{s.username} ({s.role})</span> },
                { header: "Device", render: (s) => s.device_label },
                { header: "IP / Region", render: (s) => `${s.ip_masked} · ${s.location_bucket}` },
                { header: "MFA", render: (s) => (s.mfa_verified ? "Verified" : "Pending") },
                {
                  header: "State",
                  render: (s) => (
                    <span className={s.is_revoked ? "text-red-300" : "text-emerald-300"}>
                      {s.is_revoked ? `Revoked (${s.revoked_reason || ""})` : "Active"}
                    </span>
                  ),
                },
                {
                  header: "Action",
                  render: (s) =>
                    !s.is_revoked ? (
                      <button
                        type="button"
                        onClick={async () => {
                          await api.del(`/api/v1/admin/sessions/${s.session_id}`);
                          loadData();
                        }}
                        className="inline-flex items-center gap-1 rounded bg-red-500/20 px-2 py-1 text-[11px] font-semibold text-red-200 hover:bg-red-500/30"
                      >
                        <Trash2 className="h-3 w-3" /> Revoke
                      </button>
                    ) : null,
                },
              ]}
            />
          </div>

          {/* MFA Policy Configuration (Feature 11) */}
          {settings && (
            <div className="rounded-xl border border-portal-border bg-portal-surface p-4">
              <h3 className="font-display text-sm font-bold text-cyan-200">Platform MFA Enforcement Policy</h3>
              <div className="mt-3 grid gap-3 sm:grid-cols-4">
                {["enforce_admin", "enforce_forensics", "enforce_analyst", "enforce_customer"].map((k) => {
                  const val = Boolean(settings.mfa_policy?.[k]);
                  return (
                    <button
                      key={k}
                      type="button"
                      onClick={() =>
                        updateSettingsSection(
                          { mfa_policy: { ...settings.mfa_policy, [k]: !val } },
                          `Toggled ${k}`,
                        )
                      }
                      className={`rounded-xl border p-3 text-left text-xs ${
                        val ? "border-cyan-400 bg-cyan-500/20 text-cyan-100" : "border-slate-700 bg-black/30 text-slate-300"
                      }`}
                    >
                      <div className="font-mono font-bold">{k}</div>
                      <div className="mt-1">{val ? "Policy Required" : "Optional (User Enrollment)"}</div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Login Activity & Failed Auth Tracking (Features 9, 10) */}
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="font-display text-sm font-bold text-cyan-200">Authentication &amp; Failed Login Activity</h3>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input type="checkbox" checked={onlyFailedLogins} onChange={(e) => setOnlyFailedLogins(e.target.checked)} />
                Failed attempts only
              </label>
            </div>
            <DataTable
              keyFn={(l) => l.login_id}
              rows={logins}
              columns={[
                { header: "Time", render: (l) => new Date(l.occurred_at).toLocaleString() },
                { header: "Username", render: (l) => <span className="font-mono">{l.username_attempted}</span> },
                {
                  header: "Outcome",
                  render: (l) => (
                    <span className={l.success ? "text-emerald-300" : "font-semibold text-red-300"}>
                      {l.success ? "SUCCESS" : `FAILED (${l.failure_reason})`}
                    </span>
                  ),
                },
                { header: "IP (Demo)", render: (l) => <span className="font-mono">{l.ip_demo}</span> },
                { header: "Region", render: (l) => l.location_bucket },
                { header: "New Device?", render: (l) => (l.is_new_device ? "YES" : "No") },
              ]}
            />
          </div>

          {/* Suspicious IP Intelligence (Feature 13) */}
          <div>
            <h3 className="mb-2 font-display text-sm font-bold text-cyan-200">Suspicious IP Intelligence (TEST-NET)</h3>
            <DataTable
              keyFn={(ip) => ip.ip_demo}
              rows={suspiciousIps}
              columns={[
                { header: "IP (RFC 5737)", render: (ip) => <span className="font-mono text-cyan-300">{ip.ip_demo}</span> },
                { header: "Reputation", render: (ip) => <RiskBadge band={ip.reputation === "high_risk" ? "high" : "medium"} /> },
                { header: "Tag", render: (ip) => ip.tag },
                {
                  header: "Blocklist Status",
                  render: (ip) => (
                    <button
                      type="button"
                      onClick={async () => {
                        await api.post("/api/v1/admin/suspicious-ips/toggle", {
                          ip_demo: ip.ip_demo,
                          blocked: !ip.blocked,
                        });
                        loadData();
                      }}
                      className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${
                        ip.blocked ? "bg-red-500/20 text-red-200" : "bg-slate-700 text-slate-200"
                      }`}
                    >
                      {ip.blocked ? "Blocked (Unblock)" : "Watchlist (Block)"}
                    </button>
                  ),
                },
              ]}
            />
          </div>
        </div>
      )}

      {tab === "platform" && overview && (
        <div className="space-y-6">
          {/* System Health, API Monitoring, DB Health, ML Status (Features 14, 15, 16, 19) */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <MetricCard
              label="API & Database Health"
              value={overview.system_health.database_ready ? "READY" : "DEGRADED"}
              subtext={`p50: ${overview.system_health.api_telemetry.p50_latency_ms}ms · p95: ${overview.system_health.api_telemetry.p95_latency_ms}ms`}
              icon={<Database className="h-4 w-4" />}
            />
            <MetricCard
              label="API Request Telemetry"
              value={overview.system_health.api_telemetry.total_requests}
              subtext={`4xx: ${overview.system_health.api_telemetry.error_4xx} · 5xx: ${overview.system_health.api_telemetry.error_5xx}`}
              icon={<Activity className="h-4 w-4" />}
            />
            <MetricCard
              label="ML Model Deployment"
              value={models?.loaded ? `LIVE (${models.active_version})` : "UNAVAILABLE"}
              subtext={`IF PR-AUC: ${models?.evaluation?.test?.isolation_forest?.pr_auc ?? "N/A"}`}
              icon={<Cpu className="h-4 w-4" />}
            />
            <MetricCard
              label="Database Row Counts"
              value={`${overview.system_health.database_tables.transactions} TX`}
              subtext={`Users: ${overview.system_health.database_tables.users} · Audit: ${overview.system_health.database_tables.audit_events}`}
              icon={<Server className="h-4 w-4" />}
            />
          </div>

          {/* Alert Escalation Configuration & Safe Emergency Controls (Features 17, 20) */}
          {settings && (
            <div className="grid gap-5 lg:grid-cols-2">
              <div className="rounded-xl border border-portal-border bg-portal-surface p-4 space-y-3">
                <h3 className="flex items-center gap-2 font-display text-sm font-bold text-cyan-200">
                  <Sliders className="h-4 w-4" /> Alert Escalation Thresholds
                </h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="text-slate-400">Medium Threshold</label>
                    <input
                      type="number"
                      step="0.05"
                      min="0.1"
                      max="0.9"
                      value={settings.escalation_policy?.medium_threshold ?? 0.45}
                      onChange={(e) =>
                        updateSettingsSection(
                          {
                            escalation_policy: {
                              ...settings.escalation_policy,
                              medium_threshold: parseFloat(e.target.value),
                            },
                          },
                          "Updated medium escalation threshold",
                        )
                      }
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-white"
                    />
                  </div>
                  <div>
                    <label className="text-slate-400">High Threshold</label>
                    <input
                      type="number"
                      step="0.05"
                      min="0.2"
                      max="0.99"
                      value={settings.escalation_policy?.high_threshold ?? 0.68}
                      onChange={(e) =>
                        updateSettingsSection(
                          {
                            escalation_policy: {
                              ...settings.escalation_policy,
                              high_threshold: parseFloat(e.target.value),
                            },
                          },
                          "Updated high escalation threshold",
                        )
                      }
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-white"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await api.post("/api/v1/admin/models/reload");
                    loadData();
                  }}
                  className="rounded-lg border border-cyan-400/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
                >
                  Reload &amp; Verify ML Checksums
                </button>
              </div>

              <div className="rounded-xl border border-red-500/30 bg-red-950/20 p-4 space-y-3">
                <h3 className="flex items-center gap-2 font-display text-sm font-bold text-red-200">
                  <ShieldAlert className="h-4 w-4" /> Safe Emergency Controls (Audited)
                </h3>
                <p className="text-xs text-slate-300">
                  Controls safely pause demo ingestion, alert fan-out, or enable read-only mode without deleting records.
                </p>
                <div className="grid gap-2 sm:grid-cols-3">
                  {[
                    { key: "demo_ingestion_paused", label: "Pause Demo Ingestion" },
                    { key: "alert_fanout_paused", label: "Pause Alert Fan-Out" },
                    { key: "read_only_mode", label: "Read-Only Mode" },
                  ].map((ctrl) => {
                    const active = Boolean(settings.emergency_controls?.[ctrl.key]);
                    return (
                      <button
                        key={ctrl.key}
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: `${active ? "Disable" : "Enable"} ${ctrl.label}?`,
                            msg: "This emergency platform control is recorded in the immutable-style audit log.",
                            fn: () => {
                              updateSettingsSection(
                                {
                                  emergency_controls: {
                                    ...settings.emergency_controls,
                                    [ctrl.key]: !active,
                                  },
                                },
                                `Emergency toggle ${ctrl.key}=${!active}`,
                              );
                              setConfirmAction(null);
                            },
                          })
                        }
                        className={`rounded-lg border px-2.5 py-2 text-xs font-semibold ${
                          active ? "border-red-400 bg-red-500/30 text-red-100" : "border-slate-700 bg-black/40 text-slate-300"
                        }`}
                      >
                        {ctrl.label}: {active ? "ON" : "OFF"}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* Audit Log Explorer (Feature 18) */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-cyan-200">
                <FileSearch className="h-4 w-4" /> Hash-Chained Audit Log Explorer
              </h3>
              <input
                placeholder="Filter by action (e.g. auth, case, admin)..."
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <DataTable
              keyFn={(a) => a.audit_id}
              rows={auditLogs}
              columns={[
                { header: "Seq#", render: (a) => <span className="font-mono text-cyan-300">#{a.seq_no}</span> },
                { header: "Time", render: (a) => new Date(a.occurred_at).toLocaleString() },
                { header: "Actor Role", render: (a) => a.actor_role },
                { header: "Action", render: (a) => <span className="font-mono">{a.action}</span> },
                { header: "Resource", render: (a) => `${a.resource_type}:${a.resource_id.slice(0, 14)}` },
                { header: "Outcome", render: (a) => a.outcome },
                { header: "Chain Hash", render: (a) => <span className="font-mono text-[11px]">{a.entry_hash}</span> },
              ]}
            />
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={confirmAction?.title || ""}
        message={confirmAction?.msg || ""}
        danger
        onConfirm={() => confirmAction?.fn()}
        onCancel={() => setConfirmAction(null)}
      />
    </AppShell>
  );
}
