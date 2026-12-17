import React, { useCallback, useEffect, useState } from "react";
import {
  Bell,
  CheckCircle2,
  CreditCard,
  HelpCircle,
  Lock,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserPlus,
  Wallet,
} from "lucide-react";
import { Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { api, AuthUser } from "../../api/client";
import { useRealtime } from "../../api/useRealtime";
import { DataTable, ErrorPanel, MetricCard, RiskBadge, formatINR } from "../../components/shared";
import { AppShell, NavTab } from "../../layouts/AppShell";

const CUSTOMER_TABS: NavTab[] = [
  { id: "overview", label: "Account & Transactions", icon: <Wallet className="h-4 w-4" /> },
  { id: "security", label: "Security Centre & MFA", icon: <ShieldCheck className="h-4 w-4" /> },
  { id: "controls", label: "Beneficiaries, Limits & Support", icon: <Lock className="h-4 w-4" /> },
];

const PIE_COLORS = ["#10b981", "#14b8a6", "#06b6d4", "#34d399", "#2dd4bf", "#a7f3d0"];

export function CustomerPortal({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [tab, setTab] = useState("overview");
  const [overview, setOverview] = useState<any>(null);
  const [txs, setTxs] = useState<any[]>([]);
  const [txSearch, setTxSearch] = useState("");
  const [sessions, setSessions] = useState<any[]>([]);
  const [loginHistory, setLoginHistory] = useState<any[]>([]);
  const [beneficiaries, setBeneficiaries] = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any>({ items: [], preferences: {} });
  const [phishingQuiz, setPhishingQuiz] = useState<any[]>([]);
  const [quizAnswers, setQuizAnswers] = useState<Record<string, boolean>>({});
  const [mfaSetup, setMfaSetup] = useState<any>(null);
  const [mfaConfirmCode, setMfaConfirmCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [lastPaymentResult, setLastPaymentResult] = useState<any>(null);

  // Simulated transfer form
  const [transfer, setTransfer] = useState({
    amount_inr: "1500",
    channel: "UPI",
    category: "groceries",
    counterparty_ref_masked: "UPI-FRESH-9912",
    location_bucket: "IN-MH",
    device_id: "dev-ananya-pixel",
  });

  // New beneficiary form
  const [newBen, setNewBen] = useState({ alias_name: "", account_ref_masked: "", bank_code: "SENTINEL-SIM" });

  // Limits
  const [limits, setLimits] = useState({ daily_limit_inr: 150000, tx_alert_threshold_inr: 25000 });

  // AI Security Assistant
  const [aiQuestion, setAiQuestion] = useState("Why was my recent high-value transfer placed under review?");
  const [aiResponse, setAiResponse] = useState<any>(null);

  const loadData = useCallback(async () => {
    try {
      setError(null);
      const [ov, txRes, sess, lg, ben, notifs, quiz] = await Promise.all([
        api.get("/api/v1/customer/overview"),
        api.get(`/api/v1/transactions?page=1&page_size=25&search=${encodeURIComponent(txSearch)}`),
        api.get("/api/v1/auth/sessions"),
        api.get("/api/v1/customer/login-history"),
        api.get("/api/v1/customer/beneficiaries"),
        api.get("/api/v1/customer/notifications"),
        api.get("/api/v1/customer/phishing-quiz"),
      ]);
      setOverview(ov);
      setTxs(txRes.items || []);
      setSessions(sess);
      setLoginHistory(lg);
      setBeneficiaries(ben);
      setNotifications(notifs);
      setPhishingQuiz(quiz);
      setLimits({
        daily_limit_inr: ov.customer.daily_limit_inr,
        tx_alert_threshold_inr: ov.customer.tx_alert_threshold_inr,
      });
    } catch (err: any) {
      setError(err.message || "Failed to load customer portal");
    }
  }, [txSearch]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const { status: wsStatus, lastUpdated } = useRealtime(true, () => {
    loadData();
  });

  const submitTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      const res = await api.post("/api/v1/customer/transfer", {
        ...transfer,
        amount_inr: Number(transfer.amount_inr),
      });
      setLastPaymentResult(res);
      setNotice(
        res.status === "under_review"
          ? `Payment flagged for protective review (${res.score?.risk_band}). Please confirm or report below.`
          : `Simulated payment ${res.source_event_id} scored ${res.score?.risk_band?.toUpperCase()} risk.`,
      );
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const confirmTransaction = async (txId: string, recognized: boolean) => {
    try {
      await api.post(`/api/v1/customer/transactions/${txId}/confirm`, {
        recognized,
        note: recognized ? "Confirmed in Customer Portal" : "Disputed in Customer Portal",
      });
      setNotice(recognized ? "Thank you — transaction confirmed." : "Marked for review.");
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const reportSuspicious = async (txId: string) => {
    try {
      const res = await api.post(`/api/v1/customer/transactions/${txId}/report-suspicious`, {
        reason: "Customer reported unrecognized activity from Secure Banking Portal",
      });
      setNotice(`${res.message} (Case ${res.case_ref}, Incident ${res.incident_ref})`);
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const startMfaEnroll = async () => {
    try {
      const res = await api.post("/api/v1/auth/mfa/enroll");
      setMfaSetup(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const confirmMfaEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post("/api/v1/auth/mfa/confirm", { code: mfaConfirmCode });
      setMfaSetup(null);
      setMfaConfirmCode("");
      setNotice("Two-factor authentication (TOTP) is now enabled on your account.");
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <AppShell
      user={user}
      tabs={CUSTOMER_TABS}
      activeTab={tab}
      onTabChange={setTab}
      wsStatus={wsStatus}
      lastUpdated={lastUpdated}
      onLogout={onLogout}
    >
      {error && <ErrorPanel message={error} onRetry={loadData} />}
      {notice && (
        <div className="rounded-xl border border-emerald-400/40 bg-emerald-950/40 px-4 py-3 text-xs text-emerald-100">
          {notice}
        </div>
      )}

      {tab === "overview" && overview && (
        <div className="space-y-5">
          {overview.customer.status !== "active" && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-400/50 bg-amber-950/40 px-4 py-3 text-xs text-amber-100">
              <div>
                <strong>Account Status: {overview.customer.status.toUpperCase()}</strong> — Outbound payments are paused while protective review is active.
              </div>
              <button
                type="button"
                onClick={async () => {
                  const res = await api.post("/api/v1/customer/protection-request");
                  setError(null);
                  setNotice(res.message);
                  loadData();
                }}
                className="rounded-lg bg-emerald-500 px-3 py-1.5 font-bold text-slate-950 hover:bg-emerald-400"
              >
                Clear Protective Review &amp; Resume Payments
              </button>
            </div>
          )}

          {/* Calm Fintech KPIs (Features 2, 3, 17, 19) */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <MetricCard
              label="Available Balance (Simulated)"
              value={formatINR(overview.account.available_balance_inr)}
              subtext={`Account ${overview.account.account_number_masked} · ${overview.customer.status}`}
              icon={<Wallet className="h-4 w-4" />}
            />
            <MetricCard
              label="Security Scorecard"
              value={`${overview.security_scorecard.score} / 100`}
              subtext={overview.security_scorecard.mfa_enabled ? "TOTP MFA active" : "Enable MFA in Security Centre"}
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <MetricCard
              label="Payments Under Review"
              value={overview.stats.under_review_count}
              subtext={`${overview.stats.total_transactions} total recorded transactions`}
              icon={<ShieldAlert className="h-4 w-4" />}
            />
            <MetricCard
              label="Active Devices / New Logins"
              value={`${overview.stats.active_sessions} / ${overview.stats.new_device_alerts}`}
              subtext="Manage sessions anytime in Security Centre"
              icon={<Bell className="h-4 w-4" />}
            />
          </div>

          <div className="grid gap-5 lg:grid-cols-12">
            {/* Simulate Personal Payment + Transaction Categorization Chart (Features 6, 11) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 lg:col-span-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 font-display text-sm font-bold text-emerald-200">
                  <CreditCard className="h-4 w-4" /> Make Simulated Payment (Live ML Check)
                </h3>
              </div>

              {/* Budget & Risk Band Guide */}
              <div className="rounded-xl border border-portal-border bg-black/30 p-3 text-[11px] space-y-1.5">
                <div className="flex flex-wrap justify-between gap-1 text-slate-300">
                  <span>
                    Typical Spend: <strong className="text-emerald-300">{formatINR(overview.customer.median_spend_inr)}</strong>
                  </span>
                  <span>
                    Budget Alert: <strong className="text-amber-300">{formatINR(overview.customer.tx_alert_threshold_inr)}</strong>
                  </span>
                  <span>
                    Daily Cap: <strong className="text-white">{formatINR(overview.customer.daily_limit_inr)}</strong>
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-1.5 pt-1 text-center font-mono text-[10px]">
                  <button
                    type="button"
                    onClick={() =>
                      setTransfer({
                        ...transfer,
                        amount_inr: String(Math.max(500, Math.round(overview.customer.median_spend_inr))),
                        device_id: "dev-ananya-pixel",
                        location_bucket: "IN-MH",
                      })
                    }
                    className="rounded border border-emerald-400/40 bg-emerald-500/15 px-1.5 py-1 text-emerald-200 hover:bg-emerald-500/25"
                    title="Fill routine LOW-risk amount"
                  >
                    LOW: ≤ {formatINR(Math.round(overview.customer.tx_alert_threshold_inr * 0.35))}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setTransfer({
                        ...transfer,
                        amount_inr: String(Math.round(overview.customer.tx_alert_threshold_inr * 0.65)),
                        device_id: "dev-ananya-pixel",
                        location_bucket: "IN-MH",
                      })
                    }
                    className="rounded border border-amber-400/40 bg-amber-500/15 px-1.5 py-1 text-amber-200 hover:bg-amber-500/25"
                    title="Fill MEDIUM-risk amount near budget"
                  >
                    MED: ~{formatINR(Math.round(overview.customer.tx_alert_threshold_inr * 0.65))}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setTransfer({
                        ...transfer,
                        amount_inr: String(
                          Math.min(
                            overview.customer.daily_limit_inr,
                            Math.round(overview.customer.tx_alert_threshold_inr * 1.8),
                          ),
                        ),
                        device_id: "unseen-demo-device",
                        location_bucket: "SIM-FOREIGN-EU",
                      })
                    }
                    className="rounded border border-red-400/40 bg-red-500/15 px-1.5 py-1 text-red-200 hover:bg-red-500/25"
                    title="Fill HIGH-risk amount & unseen device"
                  >
                    HIGH: ≥ {formatINR(Math.round(overview.customer.tx_alert_threshold_inr * 1.6))}
                  </button>
                </div>
              </div>

              <form onSubmit={submitTransfer} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="text-slate-300">Amount (INR)</label>
                    <input
                      type="number"
                      min="1"
                      value={transfer.amount_inr}
                      onChange={(e) => setTransfer({ ...transfer, amount_inr: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-3 py-2 text-white"
                    />
                  </div>
                  <div>
                    <label className="text-slate-300">Channel</label>
                    <select
                      value={transfer.channel}
                      onChange={(e) => setTransfer({ ...transfer, channel: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-2.5 py-2 text-white"
                    >
                      <option value="UPI">UPI</option>
                      <option value="NEFT">NEFT</option>
                      <option value="IMPS">IMPS</option>
                      <option value="MOBILE_APP">MOBILE_APP</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="text-slate-300">Recipient</label>
                    <input
                      value={transfer.counterparty_ref_masked}
                      onChange={(e) => setTransfer({ ...transfer, counterparty_ref_masked: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-3 py-2 text-white"
                    />
                  </div>
                  <div>
                    <label className="text-slate-300">Category</label>
                    <select
                      value={transfer.category}
                      onChange={(e) => setTransfer({ ...transfer, category: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-2.5 py-2 text-white"
                    >
                      <option value="groceries">Groceries</option>
                      <option value="utilities">Utilities</option>
                      <option value="peer_transfer">Peer Transfer</option>
                      <option value="retail">Retail</option>
                      <option value="travel">Travel</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="text-slate-300">Device (Context)</label>
                    <select
                      value={transfer.device_id}
                      onChange={(e) => setTransfer({ ...transfer, device_id: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-2.5 py-2 text-white"
                    >
                      <option value="dev-ananya-pixel">Trusted Pixel 8</option>
                      <option value="unseen-demo-device">Unknown New Device</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-slate-300">Location (Context)</label>
                    <select
                      value={transfer.location_bucket}
                      onChange={(e) => setTransfer({ ...transfer, location_bucket: e.target.value })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-2.5 py-2 text-white"
                    >
                      <option value="IN-MH">IN-MH (Home)</option>
                      <option value="SIM-FOREIGN-EU">SIM-FOREIGN-EU</option>
                    </select>
                  </div>
                </div>
                <button
                  type="submit"
                  className="w-full rounded-xl bg-emerald-500 py-2.5 text-xs font-bold text-slate-950 hover:bg-emerald-400"
                >
                  Send Simulated Payment
                </button>
              </form>

              {lastPaymentResult?.score && (
                <div className="rounded-xl border border-portal-border bg-black/35 p-3 text-xs space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] text-slate-300">{lastPaymentResult.source_event_id}</span>
                    <RiskBadge band={lastPaymentResult.score.risk_band} />
                  </div>
                  <div className="text-[11px] text-slate-300">
                    ML Risk Score: <strong className="font-mono text-white">{lastPaymentResult.score.combined_risk_score}</strong>{" "}
                    (IF: {lastPaymentResult.score.isolation_forest_score})
                  </div>
                  <p className="text-[11px] text-slate-400">{lastPaymentResult.score.customer_explanation_text}</p>
                </div>
              )}

              <div className="border-t border-portal-border pt-3">
                <h4 className="text-xs font-semibold text-emerald-200">Spending by Category</h4>
                <div className="mt-2 h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={overview.category_breakdown}
                        dataKey="amount_inr"
                        nameKey="category"
                        cx="50%"
                        cy="46%"
                        innerRadius={30}
                        outerRadius={58}
                      >
                        {(overview.category_breakdown || []).map((_: any, idx: number) => (
                          <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ backgroundColor: "#082522", borderColor: "#10b981", fontSize: 12 }} />
                      <Legend wrapperStyle={{ fontSize: "11px" }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {/* Transaction History, Search, Confirmation & Suspicious Reporting (Features 4, 5, 11, 12, 15) */}
            <div className="space-y-3 lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-sm font-bold text-emerald-200">Your Transaction Activity</h3>
                <input
                  placeholder="Search merchant, category, ref..."
                  value={txSearch}
                  onChange={(e) => setTxSearch(e.target.value)}
                  className="rounded-lg border border-portal-border bg-black/35 px-3 py-1.5 text-xs text-white"
                />
              </div>

              <DataTable
                keyFn={(t) => t.transaction_id}
                rows={txs}
                columns={[
                  { header: "Date", render: (t) => new Date(t.occurred_at).toLocaleDateString() },
                  {
                    header: "Counterparty / Category",
                    render: (t) => (
                      <div>
                        <div className="font-semibold text-white">{t.counterparty_ref_masked}</div>
                        <div className="text-[10px] text-slate-400">{t.category} · {t.channel}</div>
                      </div>
                    ),
                  },
                  { header: "Amount", render: (t) => <span className="font-semibold">{formatINR(t.amount_inr)}</span> },
                  {
                    header: "Status",
                    render: (t) => (
                      <div className="space-y-1">
                        <RiskBadge band={t.risk_band} />
                        <div className="text-[10px] uppercase text-slate-300">{t.status}</div>
                      </div>
                    ),
                  },
                  {
                    header: "Verification",
                    render: (t) => (
                      <div className="flex flex-wrap gap-1.5">
                        {t.status === "under_review" && (
                          <button
                            type="button"
                            onClick={() => confirmTransaction(t.transaction_id, true)}
                            className="inline-flex items-center gap-1 rounded bg-emerald-500/20 px-2 py-1 text-[10px] font-semibold text-emerald-200 hover:bg-emerald-500/30"
                          >
                            <CheckCircle2 className="h-3 w-3" /> Confirm Mine
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => reportSuspicious(t.transaction_id)}
                          className="rounded bg-red-500/20 px-2 py-1 text-[10px] font-semibold text-red-200 hover:bg-red-500/30"
                        >
                          Report Suspicious
                        </button>
                      </div>
                    ),
                  },
                ]}
              />
            </div>
          </div>
        </div>
      )}

      {tab === "security" && overview && (
        <div className="space-y-6">
          <div className="grid gap-5 lg:grid-cols-2">
            {/* MFA Enrollment (Feature 10) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-emerald-200">
                <Shield className="h-4 w-4" /> Two-Factor Authentication (TOTP MFA)
              </h3>
              <p className="text-xs text-slate-300">
                Status:{" "}
                <span className="font-bold text-emerald-300">
                  {overview.security_scorecard.mfa_enabled ? "ENABLED" : "NOT ENROLLED"}
                </span>
              </p>

              {!overview.security_scorecard.mfa_enabled && !mfaSetup && (
                <button
                  type="button"
                  onClick={startMfaEnroll}
                  className="rounded-xl bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
                >
                  Begin TOTP Enrollment
                </button>
              )}

              {mfaSetup && (
                <form onSubmit={confirmMfaEnroll} className="space-y-3 rounded-xl border border-emerald-400/40 bg-black/35 p-4 text-xs">
                  <div>
                    <div className="font-semibold text-emerald-200">1. Add Secret to Authenticator App:</div>
                    <div className="mt-1 rounded bg-black/50 p-2 font-mono text-emerald-300">{mfaSetup.secret_manual_entry}</div>
                  </div>
                  <div>
                    <div className="font-semibold text-emerald-200">2. Save Single-Use Recovery Codes (Shown Once):</div>
                    <div className="mt-1 grid grid-cols-2 gap-1 font-mono text-[11px] text-slate-200">
                      {mfaSetup.recovery_codes_once.map((c: string) => (
                        <span key={c} className="rounded bg-black/40 px-2 py-1">{c}</span>
                      ))}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={mfaConfirmCode}
                      onChange={(e) => setMfaConfirmCode(e.target.value)}
                      placeholder="Enter 6-digit TOTP code"
                      required
                      className="flex-1 rounded-lg border border-portal-border bg-black/50 px-3 py-1.5 font-mono text-white"
                    />
                    <button type="submit" className="rounded-lg bg-emerald-500 px-3 py-1.5 font-bold text-slate-950">
                      Confirm MFA
                    </button>
                  </div>
                </form>
              )}

              {/* Security Scorecard Factors & Temporary Account Protection (Features 13, 17) */}
              <div className="space-y-2 border-t border-portal-border pt-3">
                <h4 className="text-xs font-semibold text-emerald-200">Security Scorecard Breakdown</h4>
                {overview.security_scorecard.factors.map((f: any, i: number) => (
                  <div key={i} className="flex items-center justify-between rounded-lg bg-black/25 px-3 py-2 text-xs">
                    <span>{f.label}</span>
                    <span className="font-mono text-emerald-300">+{f.points} pts ({f.status})</span>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={async () => {
                    const res = await api.post("/api/v1/customer/protection-request");
                    setNotice(res.message);
                    loadData();
                  }}
                  className="mt-2 w-full rounded-xl border border-amber-400/40 bg-amber-500/15 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
                >
                  {overview.customer.status === "active"
                    ? "Request Temporary Protective Review (Simulated)"
                    : "Clear Temporary Protective Review"}
                </button>
              </div>
            </div>

            {/* Active Session Management (Feature 9) */}
            <div className="space-y-3">
              <h3 className="font-display text-sm font-bold text-emerald-200">Active Devices &amp; Sessions</h3>
              <DataTable
                keyFn={(s) => s.session_id}
                rows={sessions}
                columns={[
                  {
                    header: "Device",
                    render: (s) => (
                      <div>
                        <div className="font-semibold text-white">
                          {s.device_label} {s.is_current && <span className="text-emerald-300">(Current)</span>}
                        </div>
                        <div className="text-[10px] text-slate-400">{s.ip_masked} · {s.location_bucket}</div>
                      </div>
                    ),
                  },
                  {
                    header: "State",
                    render: (s) => (s.is_revoked ? <span className="text-red-300">Revoked</span> : <span className="text-emerald-300">Active</span>),
                  },
                  {
                    header: "Action",
                    render: (s) =>
                      !s.is_revoked ? (
                        <button
                          type="button"
                          onClick={async () => {
                            await api.del(`/api/v1/auth/sessions/${s.session_id}`);
                            loadData();
                          }}
                          className="rounded bg-red-500/20 px-2 py-1 text-[11px] font-semibold text-red-200"
                        >
                          Revoke
                        </button>
                      ) : null,
                  },
                ]}
              />
            </div>
          </div>

          {/* Login History & New Device Alerts (Features 7, 8) */}
          <div>
            <h3 className="mb-2 font-display text-sm font-bold text-emerald-200">Sign-In History &amp; New Device Alerts</h3>
            <DataTable
              keyFn={(l) => l.login_id}
              rows={loginHistory}
              columns={[
                { header: "Time", render: (l) => new Date(l.occurred_at).toLocaleString() },
                { header: "Status", render: (l) => (l.success ? "Signed In" : `Failed (${l.failure_reason})`) },
                { header: "IP (Sim)", render: (l) => <span className="font-mono">{l.ip_demo}</span> },
                { header: "Region", render: (l) => l.location_bucket },
                {
                  header: "New Device Alert",
                  render: (l) => (l.is_new_device ? <RiskBadge band="medium" /> : "Recognized"),
                },
              ]}
            />
          </div>
        </div>
      )}

      {tab === "controls" && (
        <div className="space-y-6">
          <div className="grid gap-5 lg:grid-cols-2">
            {/* Beneficiary Management (Feature 14) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-emerald-200">
                <UserPlus className="h-4 w-4" /> Trusted Beneficiaries
              </h3>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await api.post("/api/v1/customer/beneficiaries", newBen);
                  setNewBen({ alias_name: "", account_ref_masked: "", bank_code: "SENTINEL-SIM" });
                  loadData();
                }}
                className="grid grid-cols-3 gap-2 text-xs"
              >
                <input
                  placeholder="Alias name"
                  value={newBen.alias_name}
                  onChange={(e) => setNewBen({ ...newBen, alias_name: e.target.value })}
                  required
                  className="rounded-lg border border-portal-border bg-black/35 px-2.5 py-1.5 text-white"
                />
                <input
                  placeholder="Masked Ref (UPI-XXX)"
                  value={newBen.account_ref_masked}
                  onChange={(e) => setNewBen({ ...newBen, account_ref_masked: e.target.value })}
                  required
                  className="rounded-lg border border-portal-border bg-black/35 px-2.5 py-1.5 text-white"
                />
                <button type="submit" className="rounded-lg bg-emerald-500 px-3 py-1.5 font-bold text-slate-950">
                  Add Trusted
                </button>
              </form>
              <DataTable
                keyFn={(b) => b.beneficiary_id}
                rows={beneficiaries}
                columns={[
                  { header: "Alias", render: (b) => b.alias_name },
                  { header: "Account Ref", render: (b) => <span className="font-mono">{b.account_ref_masked}</span> },
                  {
                    header: "Remove",
                    render: (b) => (
                      <button
                        type="button"
                        onClick={async () => {
                          await api.del(`/api/v1/customer/beneficiaries/${b.beneficiary_id}`);
                          loadData();
                        }}
                        className="text-red-300 hover:text-red-200"
                        aria-label="Remove beneficiary"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    ),
                  },
                ]}
              />
            </div>

            {/* Transaction Limits & Notification Preferences (Features 15, 16, 19) */}
            <div className="space-y-4">
              <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-3">
                <h3 className="font-display text-sm font-bold text-emerald-200">Transaction Limits &amp; Alert Thresholds</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="text-slate-300">Daily Transfer Limit (INR)</label>
                    <input
                      type="number"
                      value={limits.daily_limit_inr}
                      onChange={(e) => setLimits({ ...limits, daily_limit_inr: Number(e.target.value) })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-3 py-1.5 text-white"
                    />
                  </div>
                  <div>
                    <label className="text-slate-300">Unusual Spending Alert (INR)</label>
                    <input
                      type="number"
                      value={limits.tx_alert_threshold_inr}
                      onChange={(e) => setLimits({ ...limits, tx_alert_threshold_inr: Number(e.target.value) })}
                      className="mt-1 w-full rounded-lg border border-portal-border bg-black/35 px-3 py-1.5 text-white"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await api.patch("/api/v1/customer/limits", limits);
                    setNotice("Updated simulated transfer & alert thresholds.");
                    loadData();
                  }}
                  className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-bold text-slate-950"
                >
                  Save Limits
                </button>
              </div>

              <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-2.5">
                <h3 className="font-display text-sm font-bold text-emerald-200">Account Activity Notifications</h3>
                <div className="flex flex-wrap gap-2 pb-1 text-[11px]">
                  {[
                    { key: "unusual_spending_alerts", label: "Unusual Spending" },
                    { key: "new_device_alerts", label: "New Device Alerts" },
                    { key: "security_digest", label: "Security Digest" },
                  ].map((pref) => {
                    const checked = Boolean(notifications.preferences?.[pref.key]);
                    return (
                      <label
                        key={pref.key}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-portal-border bg-black/30 px-2.5 py-1 text-slate-200"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={async () => {
                            const next = {
                              unusual_spending_alerts: Boolean(notifications.preferences?.unusual_spending_alerts),
                              new_device_alerts: Boolean(notifications.preferences?.new_device_alerts),
                              security_digest: Boolean(notifications.preferences?.security_digest),
                              channel_in_app: Boolean(notifications.preferences?.channel_in_app ?? true),
                              [pref.key]: !checked,
                            };
                            await api.patch("/api/v1/customer/notifications/preferences", next);
                            loadData();
                          }}
                        />
                        {pref.label}
                      </label>
                    );
                  })}
                </div>
                <div className="max-h-36 space-y-2 overflow-y-auto">
                  {(notifications.items || []).map((n: any) => (
                    <div key={n.notif_id} className="rounded-lg border border-portal-border bg-black/30 p-2.5 text-xs">
                      <div className="font-semibold text-emerald-200">{n.title}</div>
                      <p className="mt-0.5 text-slate-300">{n.message}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          <div className="grid gap-5 lg:grid-cols-2">
            {/* Phishing Awareness Centre (Feature 18) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-emerald-200">
                <HelpCircle className="h-4 w-4" /> Phishing Awareness Centre
              </h3>
              {phishingQuiz.map((q) => {
                const ans = quizAnswers[q.id];
                return (
                  <div key={q.id} className="rounded-xl border border-portal-border bg-black/30 p-3 text-xs space-y-2">
                    <p className="text-slate-100">{q.scenario}</p>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setQuizAnswers({ ...quizAnswers, [q.id]: true })}
                        className="rounded bg-red-500/20 px-2.5 py-1 text-[11px] font-semibold text-red-200"
                      >
                        Phishing Attempt
                      </button>
                      <button
                        type="button"
                        onClick={() => setQuizAnswers({ ...quizAnswers, [q.id]: false })}
                        className="rounded bg-emerald-500/20 px-2.5 py-1 text-[11px] font-semibold text-emerald-200"
                      >
                        Safe Bank Prompt
                      </button>
                    </div>
                    {ans !== undefined && (
                      <p className={ans === q.is_phishing ? "text-emerald-300" : "text-amber-300"}>
                        {ans === q.is_phishing ? "Correct: " : "Review: "}
                        {q.guidance}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Customer Support & AI Security Assistant (Feature 20) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-emerald-200">
                <Sparkles className="h-4 w-4" /> AI Security Assistant
              </h3>
              <p className="text-[11px] text-slate-400">
                Ask about your recent payment alerts or security status. Never enter passwords, PINs, or OTP codes here.
              </p>
              <div className="flex gap-2">
                <input
                  value={aiQuestion}
                  onChange={(e) => setAiQuestion(e.target.value)}
                  className="flex-1 rounded-lg border border-portal-border bg-black/35 px-3 py-1.5 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const res = await api.post("/api/v1/ai/assist", { prompt: aiQuestion });
                      setAiResponse(res);
                    } catch (err: any) {
                      setError(err.message);
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-bold text-slate-950"
                >
                  <Send className="h-3.5 w-3.5" /> Ask
                </button>
              </div>
              {aiResponse && (
                <div className="rounded-xl border border-portal-border bg-black/40 p-3 text-xs whitespace-pre-wrap text-slate-200">
                  {aiResponse.response_markdown}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
