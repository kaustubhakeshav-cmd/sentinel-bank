import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Brain,
  Briefcase,
  CheckSquare,
  Download,
  FilePlus2,
  Filter,
  Search,
  Send,
  Sparkles,
  UserCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, AuthUser } from "../../api/client";
import { useRealtime } from "../../api/useRealtime";
import {
  DataTable,
  ErrorPanel,
  MetricCard,
  RiskBadge,
  formatINR,
} from "../../components/shared";
import { AppShell, NavTab } from "../../layouts/AppShell";

const ANALYST_TABS: NavTab[] = [
  { id: "workbench", label: "Investigation Workbench", icon: <Search className="h-4 w-4" /> },
  { id: "profiles", label: "Customer Profiles & FOREN.pptx", icon: <UserCheck className="h-4 w-4" /> },
  { id: "cases", label: "Case Workflow & AI Assistant", icon: <Briefcase className="h-4 w-4" /> },
];

export function AnalystPortal({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [tab, setTab] = useState("workbench");
  const [dashboard, setDashboard] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [txs, setTxs] = useState<any[]>([]);
  const [selectedTx, setSelectedTx] = useState<any>(null);
  const [filters, setFilters] = useState({ search: "", risk_band: "", channel: "", min_amount_inr: "" });
  const [customerProfile, setCustomerProfile] = useState<any>(null);
  const [selectedCustomerId, setSelectedCustomerId] = useState("cust-ananya-001");
  const [forenWalkthrough, setForenWalkthrough] = useState<any>(null);
  const [cases, setCases] = useState<any[]>([]);
  const [selectedCase, setSelectedCase] = useState<any>(null);
  const [noteInput, setNoteInput] = useState("");
  const [statusReason, setStatusReason] = useState("Verified transaction features and baseline deviation");
  const [aiPrompt, setAiPrompt] = useState("Summarize observed anomalies and missing telemetry for this record.");
  const [aiReply, setAiReply] = useState<any>(null);
  const [newTxAmt, setNewTxAmt] = useState("80000");
  const [newTxDevice, setNewTxDevice] = useState("unseen-dev-demo");
  const [newTxRegion, setNewTxRegion] = useState("SIM-FOREIGN-EU");
  const [error, setError] = useState<string | null>(null);

  const selectedTxIdRef = useRef<string | null>(null);
  const selectedCaseIdRef = useRef<string | null>(null);
  selectedTxIdRef.current = selectedTx?.transaction_id ?? null;
  selectedCaseIdRef.current = selectedCase?.case_id ?? null;

  const loadData = useCallback(async () => {
    try {
      setError(null);
      const q = new URLSearchParams({ page: "1", page_size: "25" });
      if (filters.search) q.set("search", filters.search);
      if (filters.risk_band) q.set("risk_band", filters.risk_band);
      if (filters.channel) q.set("channel", filters.channel);
      if (filters.min_amount_inr) q.set("min_amount_inr", filters.min_amount_inr);

      const [dash, al, txRes, ca, fw] = await Promise.all([
        api.get("/api/v1/analyst/dashboard"),
        api.get("/api/v1/analyst/alerts"),
        api.get(`/api/v1/transactions?${q.toString()}`),
        api.get("/api/v1/analyst/cases"),
        api.get("/api/v1/transactions/foren-walkthrough"),
      ]);
      setDashboard(dash);
      setAlerts(al);
      setTxs(txRes.items || []);
      setCases(ca);
      setForenWalkthrough(fw);

      if (txRes.items?.length && !selectedTxIdRef.current) {
        const firstFlagged = txRes.items.find((t: any) => t.risk_band === "high") || txRes.items[0];
        const detail = await api.get(`/api/v1/transactions/${firstFlagged.transaction_id}`);
        setSelectedTx(detail);
      }
      if (ca.length && !selectedCaseIdRef.current) {
        const cdetail = await api.get(`/api/v1/analyst/cases/${ca[0].case_id}`);
        setSelectedCase(cdetail);
      }
    } catch (err: any) {
      setError(err.message || "Failed to load analyst workbench");
    }
  }, [filters]);

  const loadProfile = useCallback(async (cid: string) => {
    try {
      const p = await api.get(`/api/v1/analyst/customers/${cid}/profile`);
      setCustomerProfile(p);
    } catch (err: any) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    loadProfile(selectedCustomerId);
  }, [selectedCustomerId, loadProfile]);

  const { status: wsStatus, lastUpdated } = useRealtime(true, () => {
    loadData();
  });

  const inspectTransaction = async (txId: string) => {
    try {
      const detail = await api.get(`/api/v1/transactions/${txId}`);
      setSelectedTx(detail);
      setAiReply(null);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const ingestSyntheticTestTx = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.post("/api/v1/transactions/ingest", {
        customer_id: "cust-ananya-001",
        amount_inr: Number(newTxAmt),
        channel: "NEFT",
        category: "peer_transfer",
        counterparty_ref_masked: "EXT-ANALYST-SIM",
        location_bucket: newTxRegion,
        device_id: newTxDevice,
      });
      await loadData();
      if (res.transaction_id) await inspectTransaction(res.transaction_id);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const createCaseFromAlert = async (alert: any) => {
    try {
      const res = await api.post("/api/v1/analyst/cases", {
        title: `Investigation: ${alert.source_event_id} (${formatINR(alert.amount_inr)})`,
        priority: alert.risk_band === "high" ? "high" : "medium",
        alert_ids: [alert.alert_id],
        initial_note: `Created from ML alert (${alert.reason_codes?.join(", ") || "anomaly"}).`,
      });
      await loadData();
      const cdetail = await api.get(`/api/v1/analyst/cases/${res.case_id}`);
      setSelectedCase(cdetail);
      setTab("cases");
    } catch (err: any) {
      setError(err.message);
    }
  };

  const transitionCase = async (nextStatus: string, resolutionCat?: string) => {
    if (!selectedCase) return;
    try {
      await api.patch(`/api/v1/analyst/cases/${selectedCase.case_id}`, {
        status: nextStatus,
        resolution_category: resolutionCat,
        reason: statusReason || `Updated to ${nextStatus}`,
        expected_version: selectedCase.version,
      });
      const updated = await api.get(`/api/v1/analyst/cases/${selectedCase.case_id}`);
      setSelectedCase(updated);
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const askAiAssistant = async () => {
    try {
      const res = await api.post("/api/v1/ai/assist", {
        prompt: aiPrompt,
        transaction_id: selectedTx?.transaction_id,
        case_id: selectedCase?.case_id,
      });
      setAiReply(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const downloadCaseExport = async (caseId: string, caseRef: string, fmt: "csv" | "json") => {
    const token = api.getAccessToken();
    const res = await fetch(`/api/v1/analyst/cases/${caseId}/export?format=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: "include",
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${caseRef}-report.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <AppShell
      user={user}
      tabs={ANALYST_TABS}
      activeTab={tab}
      onTabChange={setTab}
      wsStatus={wsStatus}
      lastUpdated={lastUpdated}
      onLogout={onLogout}
    >
      {error && <ErrorPanel message={error} onRetry={loadData} />}

      {/* KPI Header (Feature 1) */}
      {dashboard && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <MetricCard
            label="Open Triage Alerts"
            value={dashboard.queue_summary.open_alerts}
            subtext={`${dashboard.queue_summary.high_risk_alerts} high-priority anomalies`}
            icon={<Brain className="h-4 w-4" />}
          />
          <MetricCard
            label="Active Investigation Cases"
            value={dashboard.queue_summary.active_cases}
            subtext={`${dashboard.queue_summary.false_positives_marked} marked false-positive`}
            icon={<Briefcase className="h-4 w-4" />}
          />
          <MetricCard
            label="Isolation Forest PR-AUC (Test)"
            value={dashboard.model_metrics?.isolation_forest?.pr_auc ?? "N/A"}
            subtext={`F1: ${dashboard.model_metrics?.isolation_forest?.f1_score ?? "N/A"} · Model ${dashboard.active_model_version}`}
            icon={<Sparkles className="h-4 w-4" />}
          />
          <MetricCard
            label="IF vs LOF Disagreements"
            value={dashboard.queue_summary.if_vs_lof_disagreements}
            subtext="Useful contextual signal across recent scores"
            icon={<CheckSquare className="h-4 w-4" />}
          />
        </div>
      )}

      {tab === "workbench" && (
        <div className="space-y-5">
          {/* Search, Advanced Filters, & Quick Synthetic Transaction Injector (Features 2, 3) */}
          <div className="grid gap-4 lg:grid-cols-12">
            <div className="rounded-xl border border-portal-border bg-portal-surface p-4 lg:col-span-7">
              <h3 className="flex items-center gap-2 font-display text-xs font-bold uppercase tracking-wider text-fuchsia-300">
                <Filter className="h-3.5 w-3.5" /> Search &amp; Advanced Transaction Filters
              </h3>
              <div className="mt-3 grid gap-2.5 sm:grid-cols-4">
                <input
                  placeholder="Ref, merchant, region..."
                  value={filters.search}
                  onChange={(e) => setFilters({ ...filters, search: e.target.value })}
                  className="rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
                />
                <select
                  value={filters.risk_band}
                  onChange={(e) => setFilters({ ...filters, risk_band: e.target.value })}
                  className="rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="">All Risk Bands</option>
                  <option value="high">High Risk</option>
                  <option value="medium">Medium Risk</option>
                  <option value="low">Low Risk</option>
                  <option value="insufficient_data">Insufficient Data</option>
                </select>
                <select
                  value={filters.channel}
                  onChange={(e) => setFilters({ ...filters, channel: e.target.value })}
                  className="rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="">All Channels</option>
                  <option value="UPI">UPI</option>
                  <option value="NEFT">NEFT</option>
                  <option value="IMPS">IMPS</option>
                  <option value="WEB_BANKING">WEB_BANKING</option>
                  <option value="CARD_ECOM">CARD_ECOM</option>
                </select>
                <input
                  type="number"
                  placeholder="Min ₹ Amount"
                  value={filters.min_amount_inr}
                  onChange={(e) => setFilters({ ...filters, min_amount_inr: e.target.value })}
                  className="rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
                />
              </div>
            </div>

            <form
              onSubmit={ingestSyntheticTestTx}
              className="rounded-xl border border-fuchsia-500/40 bg-fuchsia-950/20 p-4 lg:col-span-5"
            >
              <h3 className="font-display text-xs font-bold uppercase tracking-wider text-fuchsia-300">
                Real-Time ML Scoring Test (Ingest Synthetic Tx)
              </h3>
              <div className="mt-2.5 grid grid-cols-3 gap-2">
                <input
                  type="number"
                  value={newTxAmt}
                  onChange={(e) => setNewTxAmt(e.target.value)}
                  className="rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-xs text-white"
                  placeholder="INR"
                />
                <input
                  value={newTxDevice}
                  onChange={(e) => setNewTxDevice(e.target.value)}
                  className="rounded-lg border border-portal-border bg-black/40 px-2.5 py-1.5 text-xs text-white"
                  placeholder="Device ID"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-fuchsia-500 px-3 py-1.5 text-xs font-bold text-slate-950 hover:bg-fuchsia-400"
                >
                  Score Live
                </button>
              </div>
              <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-400">
                <span>Region:</span>
                <select
                  value={newTxRegion}
                  onChange={(e) => setNewTxRegion(e.target.value)}
                  className="rounded border border-portal-border bg-black/40 px-1.5 py-0.5 text-[11px] text-slate-200"
                >
                  <option value="IN-MH">IN-MH (Home)</option>
                  <option value="SIM-FOREIGN-EU">SIM-FOREIGN-EU (Jump)</option>
                </select>
              </div>
            </form>
          </div>

          {/* Split Workbench: Left Transaction Table + Alert Queue / Right ML Explainability Detail */}
          <div className="grid gap-5 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-6">
              <DataTable
                keyFn={(r) => r.transaction_id}
                rows={txs}
                onRowClick={(r) => inspectTransaction(r.transaction_id)}
                columns={[
                  { header: "Ref", render: (r) => <span className="font-mono text-fuchsia-300">{r.source_event_id}</span> },
                  { header: "Customer", render: (r) => r.customer_code },
                  { header: "Amount", render: (r) => <span className="font-semibold">{formatINR(r.amount_inr)}</span> },
                  { header: "Band", render: (r) => <RiskBadge band={r.risk_band} /> },
                  { header: "IF Score", render: (r) => <span className="font-mono">{r.isolation_forest_score.toFixed(3)}</span> },
                ]}
              />

              {/* Alert Queue with One-Click Case Creation (Feature 16) */}
              <div>
                <h3 className="mb-2 font-display text-sm font-bold text-fuchsia-200">Prioritized ML Alert Queue</h3>
                <DataTable
                  keyFn={(a) => a.alert_id}
                  rows={alerts.slice(0, 8)}
                  columns={[
                    { header: "Event", render: (a) => <span className="font-mono">{a.source_event_id}</span> },
                    { header: "Amount", render: (a) => formatINR(a.amount_inr) },
                    { header: "Band", render: (a) => <RiskBadge band={a.risk_band} /> },
                    { header: "Status", render: (a) => <span className="uppercase text-[11px]">{a.status}</span> },
                    {
                      header: "Action",
                      render: (a) => (
                        <button
                          type="button"
                          onClick={() => createCaseFromAlert(a)}
                          className="inline-flex items-center gap-1 rounded bg-fuchsia-500/20 px-2 py-1 text-[11px] font-semibold text-fuchsia-200 hover:bg-fuchsia-500/30"
                        >
                          <FilePlus2 className="h-3 w-3" /> Open Case
                        </button>
                      ),
                    },
                  ]}
                />
              </div>
            </div>

            {/* Right Inspector: Features 5..14 (IF, LOF, RF, Statistical MAD, Velocity, Amount, Time, Location, Device, Feature Contributions) */}
            <div className="space-y-4 lg:col-span-6">
              {selectedTx && selectedTx.score ? (
                <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-2 border-b border-portal-border pb-3">
                    <div>
                      <div className="font-mono text-xs text-fuchsia-300">{selectedTx.source_event_id}</div>
                      <h3 className="font-display text-xl font-bold text-white">
                        {formatINR(selectedTx.amount_inr)} · {selectedTx.channel}
                      </h3>
                      <p className="text-xs text-slate-400">
                        {selectedTx.customer_name} ({selectedTx.customer_code}) · {new Date(selectedTx.occurred_at).toLocaleString()}
                      </p>
                    </div>
                    <RiskBadge band={selectedTx.score.risk_band} />
                  </div>

                  {/* Crucial academic guardrail */}
                  <div className="rounded-lg border border-amber-400/30 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                    {selectedTx.score.disclaimer}
                  </div>

                  {/* Model Comparison Cards: Isolation Forest vs LOF vs Random Forest vs Statistical MAD (Features 5, 6, 7, 8) */}
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="rounded-xl border border-fuchsia-400/40 bg-black/30 p-2.5">
                      <div className="text-[10px] uppercase text-fuchsia-300">Isolation Forest (Primary)</div>
                      <div className="mt-1 font-mono text-lg font-bold text-white">
                        {selectedTx.score.isolation_forest_score.toFixed(3)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-portal-border bg-black/30 p-2.5">
                      <div className="text-[10px] uppercase text-slate-400">LOF (Novelty)</div>
                      <div className="mt-1 font-mono text-lg font-bold text-white">
                        {selectedTx.score.lof_score.toFixed(3)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-portal-border bg-black/30 p-2.5">
                      <div className="text-[10px] uppercase text-slate-400">Random Forest (Sup.)</div>
                      <div className="mt-1 font-mono text-lg font-bold text-white">
                        {selectedTx.score.random_forest_score.toFixed(3)}
                      </div>
                    </div>
                    <div className="rounded-xl border border-portal-border bg-black/30 p-2.5">
                      <div className="text-[10px] uppercase text-slate-400">Robust MAD z-score</div>
                      <div className="mt-1 font-mono text-lg font-bold text-white">
                        {selectedTx.score.statistical_zscore.toFixed(2)}σ
                      </div>
                    </div>
                  </div>

                  {/* Contextual Signals (Velocity, Amount, Time, Location, Device — Features 9..13) */}
                  <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Customer Median:</span>{" "}
                      <span className="font-semibold text-white">
                        {formatINR(selectedTx.score.baseline_snapshot?.customer_median_amount)}
                      </span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Prior History:</span>{" "}
                      <span className="font-semibold text-white">
                        {selectedTx.score.baseline_snapshot?.prior_tx_count ?? 0} txs
                      </span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Device:</span>{" "}
                      <span className="font-mono text-white">{selectedTx.device_id || "Unknown"}</span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Region:</span>{" "}
                      <span className="font-mono text-white">{selectedTx.location_bucket || "Missing"}</span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Hour (UTC):</span>{" "}
                      <span className="font-mono text-white">{selectedTx.score.baseline_snapshot?.hour_utc}:00</span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2">
                      <span className="text-slate-400">Gap Since Last:</span>{" "}
                      <span className="font-mono text-white">
                        {selectedTx.score.baseline_snapshot?.seconds_since_last_tx}s
                      </span>
                    </div>
                    <div className="rounded-lg bg-black/30 p-2 sm:col-span-3">
                      <span className="text-slate-400">Velocity (5m / 1h / 24h):</span>{" "}
                      <span className="font-mono text-fuchsia-200">
                        {selectedTx.score.baseline_snapshot?.tx_count_5m ?? 0} /{" "}
                        {selectedTx.score.baseline_snapshot?.tx_count_1h ?? 0} /{" "}
                        {selectedTx.score.baseline_snapshot?.tx_count_24h ?? 0} prior txs
                      </span>
                    </div>
                  </div>

                  {/* Reason Codes & Computed Narrative */}
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap gap-1.5">
                      {(selectedTx.score.reason_codes || []).map((rc: string) => (
                        <span
                          key={rc}
                          className="rounded-md border border-fuchsia-400/40 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-[10px] text-fuchsia-200"
                        >
                          {rc}
                        </span>
                      ))}
                    </div>
                    <p className="text-xs leading-relaxed text-slate-200">{selectedTx.score.explanation_text}</p>
                  </div>

                  {/* Feature Contribution BarChart (Feature 14) */}
                  <div>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-fuchsia-300">
                      Feature Contribution Analysis (Perturbation Sensitivity)
                    </h4>
                    <div className="mt-2 h-48">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={selectedTx.score.feature_contributions || []}
                          layout="vertical"
                          margin={{ left: 20, right: 20 }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,121,249,0.12)" />
                          <XAxis type="number" tick={{ fontSize: 10, fill: "#cbd5e1" }} />
                          <YAxis type="category" dataKey="label" width={170} tick={{ fontSize: 10, fill: "#e2e8f0" }} />
                          <Tooltip contentStyle={{ backgroundColor: "#180d30", borderColor: "#e879f9", fontSize: 11 }} />
                          <Bar dataKey="contribution_delta" radius={[0, 4, 4, 0]}>
                            {(selectedTx.score.feature_contributions || []).map((entry: any, idx: number) => (
                              <Cell key={idx} fill={entry.contribution_delta >= 0 ? "#e879f9" : "#38bdf8"} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-portal-border bg-portal-surface p-8 text-center text-xs text-slate-400">
                  Select any transaction on the left to inspect its ML scores, baseline comparison, and feature contributions.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "profiles" && (
        <div className="space-y-6">
          {/* Customer Behavioural Profile Explorer (Feature 4) */}
          <div className="rounded-xl border border-portal-border bg-portal-surface p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="font-display text-sm font-bold text-fuchsia-200">
                Customer Behavioural Profile &amp; Baseline Window
              </h3>
              <select
                value={selectedCustomerId}
                onChange={(e) => setSelectedCustomerId(e.target.value)}
                className="rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
              >
                <option value="cust-ananya-001">CUST-SB-1001 · Ananya Sharma</option>
                <option value="cust-vikram-002">CUST-SB-1002 · Vikram Desai (SME)</option>
                <option value="cust-foren-pptx">CUST-FOREN-PPTX · FOREN.pptx Reference</option>
              </select>
            </div>

            {customerProfile && (
              <>
                <div className="grid gap-3 sm:grid-cols-4">
                  <MetricCard label="Observations" value={customerProfile.profile.observation_count} subtext={`Quality: ${customerProfile.profile.quality_flag}`} />
                  <MetricCard label="Rolling Median" value={formatINR(customerProfile.profile.median_amount_inr)} subtext={`MAD: ${formatINR(customerProfile.profile.mad_amount_inr)}`} />
                  <MetricCard label="Last Region" value={customerProfile.profile.last_location || "N/A"} subtext={`Status: ${customerProfile.status}`} />
                  <MetricCard label="Known Devices" value={customerProfile.devices.length} subtext={customerProfile.devices.map((d: any) => d.device_label).join(", ")} />
                </div>

                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="rounded-xl border border-portal-border bg-black/25 p-3">
                    <h4 className="text-xs font-semibold text-fuchsia-300">Hourly Transaction Distribution (UTC)</h4>
                    <div className="mt-2 h-44">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={customerProfile.hourly_distribution}>
                          <XAxis dataKey="hour" tick={{ fontSize: 10, fill: "#cbd5e1" }} />
                          <YAxis tick={{ fontSize: 10, fill: "#cbd5e1" }} />
                          <Tooltip contentStyle={{ backgroundColor: "#180d30", borderColor: "#e879f9", fontSize: 11 }} />
                          <Bar dataKey="count" fill="#a855f7" radius={[4, 4, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                  <DataTable<any>
                    keyFn={(t) => t.transaction_id}
                    rows={customerProfile.recent_transactions.slice(0, 6)}
                    columns={[
                      { header: "Event", render: (t) => <span className="font-mono">{t.source_event_id}</span> },
                      { header: "Amount", render: (t) => formatINR(t.amount_inr) },
                      { header: "Channel", render: (t) => t.channel },
                      { header: "Device", render: (t) => t.device_id },
                      { header: "Status", render: (t) => t.status },
                    ]}
                  />
                </div>
              </>
            )}
          </div>

          {/* FOREN.pptx Teaching Walkthrough (Section 95) */}
          {forenWalkthrough && (
            <div className="rounded-xl border border-fuchsia-400/40 bg-fuchsia-950/20 p-4 space-y-3">
              <div>
                <h3 className="font-display text-sm font-bold text-fuchsia-200">{forenWalkthrough.title}</h3>
                <p className="mt-1 text-xs text-amber-200">{forenWalkthrough.caveat}</p>
              </div>
              <DataTable<any>
                keyFn={(r) => r.source_event_id}
                rows={forenWalkthrough.items || []}
                columns={[
                  { header: "Sequence ID", render: (r) => <span className="font-mono text-fuchsia-300">{r.source_event_id}</span> },
                  { header: "Amount", render: (r) => <span className="font-bold">{formatINR(r.amount_inr)}</span> },
                  { header: "Channel", render: (r) => r.channel },
                  { header: "Isolation Forest", render: (r) => r.isolation_forest_score?.toFixed?.(4) ?? "N/A" },
                  { header: "LOF", render: (r) => r.lof_score?.toFixed?.(4) ?? "N/A" },
                  { header: "MAD z-score", render: (r) => `${r.statistical_zscore?.toFixed?.(2) ?? 0}σ` },
                  { header: "Risk Band", render: (r) => <RiskBadge band={r.risk_band} /> },
                ]}
              />
            </div>
          )}
        </div>
      )}

      {tab === "cases" && (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Case List */}
          <div className="space-y-3 lg:col-span-5">
            <h3 className="font-display text-sm font-bold text-fuchsia-200">Fraud Investigation Cases</h3>
            <DataTable
              keyFn={(c) => c.case_id}
              rows={cases}
              onRowClick={async (c) => {
                const detail = await api.get(`/api/v1/analyst/cases/${c.case_id}`);
                setSelectedCase(detail);
              }}
              columns={[
                { header: "Case Ref", render: (c) => <span className="font-mono text-fuchsia-300">{c.case_ref}</span> },
                { header: "Customer", render: (c) => c.customer_code },
                { header: "Priority", render: (c) => <RiskBadge band={c.priority} /> },
                { header: "Status", render: (c) => <span className="uppercase text-[11px]">{c.status}</span> },
              ]}
            />
          </div>

          {/* Case Verification Workflow, False Positive Marking, Notes, AI Summary & Exports (Features 15..20) */}
          <div className="space-y-4 lg:col-span-7">
            {selectedCase ? (
              <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-portal-border pb-3">
                  <div>
                    <div className="font-mono text-xs text-fuchsia-300">
                      {selectedCase.case_ref} · Version v{selectedCase.version}
                    </div>
                    <h3 className="font-display text-lg font-bold text-white">{selectedCase.title}</h3>
                    <p className="text-xs text-slate-400">
                      Customer: {selectedCase.customer_name} ({selectedCase.customer_code}) · Status:{" "}
                      <span className="font-semibold uppercase text-fuchsia-200">{selectedCase.status}</span>
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => downloadCaseExport(selectedCase.case_id, selectedCase.case_ref, "csv")}
                      className="inline-flex items-center gap-1 rounded-lg border border-portal-border px-2.5 py-1.5 text-xs text-slate-200 hover:border-fuchsia-400"
                    >
                      <Download className="h-3.5 w-3.5" /> CSV
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadCaseExport(selectedCase.case_id, selectedCase.case_ref, "json")}
                      className="inline-flex items-center gap-1 rounded-lg border border-portal-border px-2.5 py-1.5 text-xs text-slate-200 hover:border-fuchsia-400"
                    >
                      <Download className="h-3.5 w-3.5" /> JSON Report
                    </button>
                  </div>
                </div>

                {/* Analyst Verification Workflow & False-Positive Marking (Features 17, 18) */}
                <div className="space-y-2 rounded-xl border border-portal-border bg-black/25 p-3.5">
                  <label className="block text-[11px] font-semibold uppercase tracking-wider text-fuchsia-300">
                    Verification Reason (Audited &amp; Optimistically Version-Checked)
                  </label>
                  <input
                    value={statusReason}
                    onChange={(e) => setStatusReason(e.target.value)}
                    className="w-full rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
                  />
                  <div className="flex flex-wrap gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => transitionCase("investigating")}
                      className="rounded-lg bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-violet-500"
                    >
                      Mark Investigating
                    </button>
                    <button
                      type="button"
                      onClick={() => transitionCase("escalated")}
                      className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
                    >
                      Escalate to Forensics
                    </button>
                    <button
                      type="button"
                      onClick={() => transitionCase("resolved", "confirmed_fraud")}
                      className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
                    >
                      Confirm Concern
                    </button>
                    <button
                      type="button"
                      onClick={() => transitionCase("false_positive", "false_positive_expected_behaviour")}
                      className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                    >
                      Mark False Positive
                    </button>
                  </div>
                </div>

                {/* Investigation Notes (Feature 19) */}
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-fuchsia-300">Investigation Notes</h4>
                  <div className="max-h-40 space-y-2 overflow-y-auto pr-1">
                    {(selectedCase.notes || []).map((n: any) => (
                      <div key={n.note_id} className="rounded-lg border border-portal-border bg-black/30 p-2.5 text-xs">
                        <div className="flex justify-between text-[10px] text-slate-400">
                          <span className="font-mono uppercase">{n.author_role} · {n.note_type}</span>
                          <span>{new Date(n.created_at).toLocaleString()}</span>
                        </div>
                        <p className="mt-1 text-slate-200">{n.content}</p>
                      </div>
                    ))}
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Add timestamped investigation note..."
                      className="flex-1 rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        if (!noteInput.trim()) return;
                        await api.post(`/api/v1/analyst/cases/${selectedCase.case_id}/notes`, {
                          content: noteInput,
                          note_type: "note",
                        });
                        setNoteInput("");
                        const updated = await api.get(`/api/v1/analyst/cases/${selectedCase.case_id}`);
                        setSelectedCase(updated);
                      }}
                      className="rounded-lg bg-fuchsia-500 px-3 py-1.5 text-xs font-bold text-slate-950"
                    >
                      Add Note
                    </button>
                  </div>
                </div>

                {/* Constrained AI Investigation Summary Assistant (Feature 15) */}
                <div className="space-y-2 rounded-xl border border-fuchsia-400/35 bg-fuchsia-950/25 p-3.5">
                  <h4 className="flex items-center gap-1.5 text-xs font-bold text-fuchsia-200">
                    <Sparkles className="h-4 w-4" /> AI Investigation Assistant (Citation-Grounded &amp; Injection-Hardened)
                  </h4>
                  <div className="flex gap-2">
                    <input
                      value={aiPrompt}
                      onChange={(e) => setAiPrompt(e.target.value)}
                      className="flex-1 rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs text-white"
                    />
                    <button
                      type="button"
                      onClick={askAiAssistant}
                      className="inline-flex items-center gap-1 rounded-lg bg-fuchsia-500 px-3 py-1.5 text-xs font-bold text-slate-950"
                    >
                      <Send className="h-3.5 w-3.5" /> Draft Summary
                    </button>
                  </div>
                  {aiReply && (
                    <div className="mt-2 rounded-lg border border-portal-border bg-black/50 p-3 text-xs whitespace-pre-wrap text-slate-200">
                      <div className="mb-1 font-mono text-[10px] text-fuchsia-300">
                        Provider: {aiReply.provider} · Citations: {aiReply.citations?.join(", ") || "None"}
                      </div>
                      {aiReply.response_markdown}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-portal-border bg-portal-surface p-8 text-center text-xs text-slate-400">
                Select a case to manage workflow status, add notes, draft AI summaries, or export reports.
              </div>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
