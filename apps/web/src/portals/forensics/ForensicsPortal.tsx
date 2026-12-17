import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  CheckCircle,
  Download,
  FileCheck2,
  Fingerprint,
  Globe,
  Lock,
  Network,
  Play,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, AuthUser } from "../../api/client";
import { useRealtime } from "../../api/useRealtime";
import {
  ConfirmDialog,
  DataTable,
  ErrorPanel,
  EvidenceHash,
  MetricCard,
  RiskBadge,
  Timeline,
} from "../../components/shared";
import { AppShell, NavTab } from "../../layouts/AppShell";

const FORENSICS_TABS: NavTab[] = [
  { id: "soc", label: "SOC & Threat Simulation Lab", icon: <ShieldAlert className="h-4 w-4" /> },
  { id: "topology", label: "Topology, Geo & Threat Intel", icon: <Network className="h-4 w-4" /> },
  { id: "incidents", label: "Incident Response & Reports", icon: <Activity className="h-4 w-4" /> },
  { id: "evidence", label: "Evidence Vault & Audit Chain", icon: <FileCheck2 className="h-4 w-4" /> },
];

const SIM_SCENARIOS = [
  { id: "credential_stuffing", label: "Credential Stuffing + EU Transfer", badge: "TA0006 / T1110" },
  { id: "account_takeover", label: "Account Takeover (New Device + 2AM NEFT)", badge: "TA0006 / T1078" },
  { id: "burst_velocity", label: "Rapid Burst Velocity (4x IMPS)", badge: "TA0040 / T1657" },
  { id: "impossible_travel", label: "Impossible Travel (IN-MH -> US)", badge: "GEO ANOMALY" },
  { id: "phishing_transfer", label: "Phishing Lure Web Transfer", badge: "TA0001 / T1566" },
];

export function ForensicsPortal({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [tab, setTab] = useState("soc");
  const [dash, setDash] = useState<any>(null);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any>(null);
  const [incidentReport, setIncidentReport] = useState<any>(null);
  const [evidence, setEvidence] = useState<any[]>([]);
  const [auditVerify, setAuditVerify] = useState<any>(null);
  const [verifyFeedback, setVerifyFeedback] = useState<Record<string, any>>({});
  const [simRunning, setSimRunning] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<any>(null);
  const [pulseSeverity, setPulseSeverity] = useState(false);
  const [incidentFilter, setIncidentFilter] = useState<string>("");
  const [responseForm, setResponseForm] = useState({
    status: "investigated",
    containment_action: "Revoked suspicious session & flagged IP",
    suspend_sim_customer: false,
    timeline_note: "Validated telemetry correlation in Cyber Forensics Centre",
  });
  const [evDesc, setEvDesc] = useState("Preserved raw telemetry, IP indicators, and ML anomaly bundle");
  const [aiPrompt, setAiPrompt] = useState("Draft a forensic incident summary citing observed evidence and missing telemetry.");
  const [aiDraft, setAiDraft] = useState<any>(null);
  const [confirmContain, setConfirmContain] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selectedIncidentIdRef = useRef<string | null>(null);
  selectedIncidentIdRef.current = selectedIncident?.incident_id ?? null;

  const loadData = useCallback(async () => {
    try {
      setError(null);
      const q = incidentFilter ? `?incident_type=${incidentFilter}` : "";
      const [d, incs, evs, av] = await Promise.all([
        api.get("/api/v1/forensics/dashboard"),
        api.get(`/api/v1/forensics/incidents${q}`),
        api.get("/api/v1/forensics/evidence"),
        api.get("/api/v1/forensics/audit-verify"),
      ]);
      setDash(d);
      setIncidents(incs);
      setEvidence(evs);
      setAuditVerify(av);

      if (incs.length) {
        const curId = selectedIncidentIdRef.current;
        const target = curId
          ? incs.find((i: any) => i.incident_id === curId) || incs[0]
          : incs[0];
        setSelectedIncident(target);
      } else {
        setSelectedIncident(null);
      }
    } catch (err: any) {
      setError(err.message || "Failed to load cyber forensics centre");
    }
  }, [incidentFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const { status: wsStatus, events: liveEvents, lastUpdated } = useRealtime(true, (ev) => {
    if (ev.payload?.severity === "high" || ev.payload?.severity === "critical" || ev.event_type === "incident.detected") {
      setPulseSeverity(true);
      setTimeout(() => setPulseSeverity(false), 1200);
    }
    loadData();
  });

  const runSimulation = async (scenarioId: string) => {
    setSimRunning(scenarioId);
    setError(null);
    try {
      const res = await api.post("/api/v1/forensics/simulate", {
        scenario_id: scenarioId,
        target_customer_id: "cust-ananya-001",
      });
      setSimResult(res);
      setPulseSeverity(true);
      setTimeout(() => setPulseSeverity(false), 1200);
      await loadData();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSimRunning(null);
    }
  };

  const resetSimulations = async () => {
    try {
      await api.post("/api/v1/forensics/simulate/reset");
      setSimResult(null);
      await loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const applyIncidentUpdate = async () => {
    if (!selectedIncident) return;
    try {
      await api.patch(`/api/v1/forensics/incidents/${selectedIncident.incident_id}`, responseForm);
      setConfirmContain(false);
      await loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const collectEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident) return;
    try {
      await api.post("/api/v1/forensics/evidence", {
        incident_id: selectedIncident.incident_id,
        transaction_id: selectedIncident.related_transaction_id,
        description: evDesc,
      });
      await loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const verifyEvidence = async (evidenceId: string) => {
    try {
      const res = await api.get(`/api/v1/forensics/evidence/${evidenceId}/verify`);
      setVerifyFeedback((prev) => ({ ...prev, [evidenceId]: res }));
      await loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const downloadEvidence = async (evidenceId: string, evRef: string) => {
    const token = api.getAccessToken();
    const res = await fetch(`/api/v1/forensics/evidence/${evidenceId}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: "include",
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${evRef}-custody-bundle.json`;
    a.click();
    URL.revokeObjectURL(url);
    loadData();
  };

  const loadIncidentReport = async (incidentId: string) => {
    try {
      const rep = await api.get(`/api/v1/forensics/incidents/${incidentId}/report`);
      setIncidentReport(rep);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <AppShell
      user={user}
      tabs={FORENSICS_TABS}
      activeTab={tab}
      onTabChange={setTab}
      wsStatus={wsStatus}
      lastUpdated={lastUpdated}
      onLogout={onLogout}
    >
      {/* Mandatory Simulation Stamp (Section 31) */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-red-500/40 bg-red-950/35 px-4 py-2 text-xs text-red-100">
        <div className="flex items-center gap-2 font-mono">
          <span className="rounded bg-red-600 px-2 py-0.5 text-[10px] font-bold text-white">SIMULATION</span>
          <span>Synthetic cyberattack telemetry &amp; RFC 5737 test IP indicators only — zero external network scans.</span>
        </div>
        {auditVerify && (
          <span className="font-mono text-[11px] text-emerald-300">
            Audit Chain: {auditVerify.chain_intact ? `INTACT (${auditVerify.total_events} entries)` : "TAMPER ALERT"}
          </span>
        )}
      </div>

      {error && <ErrorPanel message={error} onRetry={loadData} />}

      {/* SOC KPIs (Features 1, 3, 4, 13) */}
      {dash && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <MetricCard
            label="Tracked Incidents"
            value={dash.kpis.total_incidents}
            subtext={`${dash.kpis.open_incidents} active · ${dash.kpis.critical_or_high} high/critical`}
            icon={<ShieldAlert className="h-4 w-4" />}
            pulse={pulseSeverity}
          />
          <MetricCard
            label="Preserved Evidence Vault"
            value={dash.kpis.evidence_items}
            subtext="SHA-256 checksummed & custody tracked"
            icon={<Lock className="h-4 w-4" />}
          />
          <MetricCard
            label="Failed Login Bursts (Sim)"
            value={dash.kpis.failed_login_bursts}
            subtext={`${dash.kpis.new_device_logins} new-device sign-ins`}
            icon={<Terminal className="h-4 w-4" />}
          />
          <MetricCard
            label="Audit Hash Chain"
            value={auditVerify?.chain_intact ? "VERIFIED" : "CHECK"}
            subtext={`${auditVerify?.total_events ?? 0} append-only records`}
            icon={<CheckCircle className="h-4 w-4" />}
          />
        </div>
      )}

      {tab === "soc" && dash && (
        <div className="space-y-6">
          {/* Interactive Threat Simulation Lab (Feature 2 & Section 75) */}
          <div className="rounded-2xl border border-red-500/40 bg-portal-surface p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="flex items-center gap-2 font-display text-sm font-bold text-red-200">
                  <Terminal className="h-4 w-4 text-red-400" /> Threat Simulation Laboratory (Deterministic Local Replay)
                </h3>
                <p className="text-xs text-slate-400">
                  Emit safe synthetic cyberattack events into PostgreSQL/SQLite → ML Isolation Forest scorer → Live WebSocket SOC alerts.
                </p>
              </div>
              <button
                type="button"
                onClick={resetSimulations}
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-black/40 px-3 py-1.5 text-xs font-semibold text-red-200 hover:bg-red-500/20"
              >
                <RotateCcw className="h-3.5 w-3.5" /> Reset Disposable Sim Runs
              </button>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
              {SIM_SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  disabled={simRunning !== null}
                  onClick={() => runSimulation(sc.id)}
                  className="flex flex-col justify-between rounded-xl border border-red-500/35 bg-black/45 p-3 text-left transition hover:border-red-400 hover:bg-red-950/35 disabled:opacity-50"
                >
                  <div className="font-mono text-[10px] text-red-400">{sc.badge}</div>
                  <div className="mt-1 text-xs font-semibold text-white">{sc.label}</div>
                  <div className="mt-3 inline-flex items-center gap-1 text-[11px] font-bold text-red-300">
                    <Play className="h-3 w-3" /> {simRunning === sc.id ? "Simulating..." : "Replay Attack"}
                  </div>
                </button>
              ))}
            </div>

            {simResult && (
              <div className="rounded-xl border border-red-400/50 bg-red-950/30 p-3 text-xs text-red-100">
                <span className="font-mono font-bold">[{simResult.simulation_label}]</span> Scenario{" "}
                <span className="font-mono text-red-300">{simResult.scenario_id}</span> emitted{" "}
                <strong>{simResult.emitted_count}</strong> event(s) (Run ID: <span className="font-mono">{simResult.simulation_id}</span>).
                Detector classified risk:{" "}
                <span className="font-bold uppercase">
                  {simResult.results?.[0]?.score?.risk_band || simResult.results?.[0]?.risk_band}
                </span>
              </div>
            )}
          </div>

          <div className="grid gap-5 lg:grid-cols-12">
            {/* Live Simulated Attack Monitor (WebSocket Feed) (Feature 2) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-4 lg:col-span-6 space-y-3">
              <h3 className="font-display text-sm font-bold text-red-200">
                Live Simulated Attack &amp; Alert Stream (WebSocket)
              </h3>
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {liveEvents.length ? (
                  liveEvents.map((ev) => (
                    <div
                      key={ev.event_id}
                      className="rounded-xl border border-red-500/30 bg-black/45 p-2.5 text-xs"
                    >
                      <div className="flex items-center justify-between text-[10px] text-red-300">
                        <span className="font-mono">SIMULATION · {ev.event_type}</span>
                        <span>{new Date(ev.published_at).toLocaleTimeString()}</span>
                      </div>
                      <div className="mt-1 text-slate-200">
                        {ev.payload?.incident_ref && <span className="font-mono font-bold text-red-300 mr-2">{ev.payload.incident_ref}</span>}
                        {ev.payload?.source_event_id && <span className="font-mono mr-2">{ev.payload.source_event_id}</span>}
                        {ev.payload?.risk_band && <RiskBadge band={ev.payload.risk_band} />}
                      </div>
                    </div>
                  ))
                ) : (
                  <p className="text-xs text-slate-400">
                    Waiting for live simulated telemetry... Click any Threat Simulation Lab scenario above to watch real-time detection.
                  </p>
                )}
              </div>
            </div>

            {/* Suspicious Logins & ATO Indicators (Features 3, 4) */}
            <div className="space-y-2 lg:col-span-6">
              <h3 className="font-display text-sm font-bold text-red-200">
                Suspicious Logins &amp; Credential Stuffing Telemetry
              </h3>
              <DataTable<any>
                keyFn={(l) => l.login_id}
                rows={dash.recent_suspicious_logins || []}
                columns={[
                  { header: "Time", render: (l) => new Date(l.occurred_at).toLocaleTimeString() },
                  { header: "User", render: (l) => <span className="font-mono">{l.username}</span> },
                  {
                    header: "Result",
                    render: (l) => (
                      <span className={l.success ? "text-amber-300" : "font-bold text-red-300"}>
                        {l.success ? "Login OK" : "FAILED"}
                      </span>
                    ),
                  },
                  { header: "IP (TEST-NET)", render: (l) => <span className="font-mono">{l.ip_demo}</span> },
                  { header: "Region", render: (l) => l.location_bucket },
                ]}
              />
            </div>
          </div>
        </div>
      )}

      {tab === "topology" && dash && (
        <div className="space-y-6">
          <div className="grid gap-5 lg:grid-cols-2">
            {/* Attack-Pattern Network Topology Graph (Feature 18) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-4 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-red-200">
                <Network className="h-4 w-4 text-red-400" /> Attack Entity Topology (IP ↔ Device ↔ Customer ↔ Incident)
              </h3>
              <svg viewBox="0 0 600 280" className="w-full rounded-xl border border-red-500/20 bg-black/60">
                {(dash.attack_topology?.nodes || []).slice(0, 16).map((n: any, idx: number) => {
                  const col = n.kind === "ip" ? 80 : n.kind === "device" ? 230 : n.kind === "customer" ? 380 : 520;
                  const row = 38 + ((idx * 47) % 210);
                  const fill =
                    n.kind === "ip"
                      ? "#ef4444"
                      : n.kind === "device"
                      ? "#f97316"
                      : n.kind === "customer"
                      ? "#38bdf8"
                      : "#dc2626";
                  return (
                    <g key={n.id}>
                      <line x1={col} y1={row} x2={Math.min(520, col + 135)} y2={((row + 40) % 210) + 35} stroke="rgba(239,68,68,0.28)" strokeWidth="1" />
                      <circle cx={col} cy={row} r="8" fill={fill} />
                      <text x={col} y={row + 18} textAnchor="middle" fill="#e2e8f0" fontSize="8" fontFamily="monospace">
                        {String(n.label).slice(0, 18)}
                      </text>
                    </g>
                  );
                })}
              </svg>
              <div className="flex flex-wrap gap-3 text-[11px] text-slate-300">
                <span className="text-red-400">● Source IP (TEST-NET)</span>
                <span className="text-orange-400">● Device Fingerprint</span>
                <span className="text-sky-400">● Target Synthetic Account</span>
                <span className="text-red-500">● Incident Record</span>
              </div>
            </div>

            {/* Geographic Access Anomaly Visualization (Feature 9) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-4 space-y-3">
              <h3 className="flex items-center gap-2 font-display text-sm font-bold text-red-200">
                <Globe className="h-4 w-4 text-red-400" /> Geographic Access Anomaly &amp; Impossible Travel Map (Sim)
              </h3>
              <svg viewBox="0 0 100 65" className="w-full rounded-xl border border-red-500/20 bg-black/60">
                <rect x="0" y="0" width="100" height="65" fill="none" />
                {(dash.geo_anomalies || []).map((g: any, idx: number) => (
                  <g key={idx}>
                    <line
                      x1={g.origin.x}
                      y1={g.origin.y}
                      x2={g.target.x}
                      y2={g.target.y}
                      stroke={g.is_cross_region ? "#ef4444" : "#22c55e"}
                      strokeWidth="0.6"
                      strokeDasharray="1.5 1"
                    />
                    <circle cx={g.origin.x} cy={g.origin.y} r="1.4" fill="#38bdf8" />
                    <circle cx={g.target.x} cy={g.target.y} r="1.6" fill="#ef4444" />
                    <text x={g.target.x + 2} y={g.target.y} fill="#fca5a5" fontSize="2.5" fontFamily="monospace">
                      {g.target_code}
                    </text>
                  </g>
                ))}
              </svg>
              <div className="text-[11px] text-slate-400">
                Dashed crimson paths highlight rapid synthetic region transitions (e.g. IN-MH → SIM-FOREIGN-EU/US).
              </div>
            </div>
          </div>

          <div className="grid gap-5 lg:grid-cols-3">
            {/* MITRE ATT&CK & Threat Intelligence Dashboard (Feature 20) */}
            <div className="rounded-2xl border border-portal-border bg-portal-surface p-4">
              <h3 className="font-display text-sm font-bold text-red-200">Threat Intelligence: MITRE Tactics</h3>
              <div className="mt-3 h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dash.mitre_tactics} layout="vertical" margin={{ left: 10 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(239,68,68,0.12)" />
                    <XAxis type="number" tick={{ fontSize: 10, fill: "#fca5a5" }} />
                    <YAxis type="category" dataKey="tactic" width={140} tick={{ fontSize: 9, fill: "#e2e8f0" }} />
                    <Tooltip contentStyle={{ backgroundColor: "#130e10", borderColor: "#ef4444", fontSize: 11 }} />
                    <Bar dataKey="count" fill="#ef4444" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* IP Reputation Monitor (Feature 7) */}
            <div>
              <h3 className="mb-2 font-display text-sm font-bold text-red-200">IP Reputation Indicators</h3>
              <DataTable<any>
                keyFn={(i) => i.ip_demo}
                rows={dash.ip_reputation || []}
                columns={[
                  { header: "IP (RFC 5737)", render: (i) => <span className="font-mono text-red-300">{i.ip_demo}</span> },
                  { header: "Hits", render: (i) => i.hit_count },
                  { header: "Reputation", render: (i) => <RiskBadge band={i.reputation === "high_risk" ? "high" : "medium"} /> },
                ]}
              />
            </div>

            {/* Device Fingerprint Analysis (Feature 8) */}
            <div>
              <h3 className="mb-2 flex items-center gap-1.5 font-display text-sm font-bold text-red-200">
                <Fingerprint className="h-4 w-4" /> Device Fingerprint Registry
              </h3>
              <DataTable<any>
                keyFn={(d) => d.device_id}
                rows={dash.device_fingerprints || []}
                columns={[
                  { header: "Fingerprint", render: (d) => <span className="font-mono text-[11px]">{d.device_fingerprint}</span> },
                  { header: "OS / Browser", render: (d) => `${d.os_family} / ${d.browser_family}` },
                  { header: "Trusted", render: (d) => (d.is_trusted ? "Yes" : "Unverified") },
                ]}
              />
            </div>
          </div>
        </div>
      )}

      {tab === "incidents" && (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Incident Queue (Features 5, 6, 11, 12) */}
          <div className="space-y-3 lg:col-span-5">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-sm font-bold text-red-200">Incident Queue</h3>
              <select
                value={incidentFilter}
                onChange={(e) => setIncidentFilter(e.target.value)}
                className="rounded-lg border border-portal-border bg-black/40 px-2.5 py-1 text-xs text-white"
              >
                <option value="">All Categories</option>
                <option value="account_takeover">Account Takeover</option>
                <option value="phishing">Phishing</option>
                <option value="unauthorized_transfer">Unauthorized Transfer</option>
                <option value="impossible_travel">Impossible Travel</option>
                <option value="credential_stuffing">Credential Stuffing</option>
              </select>
            </div>
            <DataTable
              keyFn={(i) => i.incident_id}
              rows={incidents}
              onRowClick={(i) => {
                setSelectedIncident(i);
                setIncidentReport(null);
              }}
              columns={[
                { header: "Ref", render: (i) => <span className="font-mono text-red-300">{i.incident_ref}</span> },
                { header: "Type", render: (i) => i.incident_type.replace("_", " ") },
                { header: "Severity", render: (i) => <RiskBadge band={i.severity} /> },
                { header: "Phase", render: (i) => <span className="uppercase text-[11px]">{i.status}</span> },
              ]}
            />
          </div>

          {/* Incident Response Workflow, Timeline, Report & AI (Features 10, 17, 19) */}
          <div className="space-y-4 lg:col-span-7">
            {selectedIncident ? (
              <div className="rounded-2xl border border-portal-border bg-portal-surface p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-portal-border pb-3">
                  <div>
                    <div className="font-mono text-xs text-red-300">
                      {selectedIncident.incident_ref} · {selectedIncident.mitre_tactic}
                    </div>
                    <h3 className="font-display text-lg font-bold text-white">{selectedIncident.title}</h3>
                    <p className="text-xs text-slate-400">
                      IP: {selectedIncident.source_ip_demo} · Device: {selectedIncident.device_ref} · Geo:{" "}
                      {selectedIncident.geo_origin} → {selectedIncident.geo_target}
                    </p>
                  </div>
                  <RiskBadge band={selectedIncident.severity} />
                </div>

                {/* Security Event Timeline (Feature 10) */}
                <div>
                  <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-red-300">
                    Chronological Telemetry Timeline (Raw Source vs Investigator Notes)
                  </h4>
                  <Timeline items={selectedIncident.timeline || []} />
                </div>

                {/* Incident Response Workflow & Simulated Containment (Feature 17) */}
                <div className="space-y-3 rounded-xl border border-red-500/30 bg-black/35 p-4 text-xs">
                  <h4 className="font-semibold text-red-200">Incident Response Lifecycle &amp; Containment</h4>
                  <div className="grid gap-2.5 sm:grid-cols-2">
                    <select
                      value={responseForm.status}
                      onChange={(e) => setResponseForm({ ...responseForm, status: e.target.value })}
                      className="rounded-lg border border-portal-border bg-black/50 px-2.5 py-1.5 text-white"
                    >
                      {["detected", "validated", "scoped", "preserved", "contained", "investigated", "recovered", "closed"].map(
                        (s) => (
                          <option key={s} value={s}>
                            Phase: {s.toUpperCase()}
                          </option>
                        ),
                      )}
                    </select>
                    <input
                      value={responseForm.containment_action}
                      onChange={(e) => setResponseForm({ ...responseForm, containment_action: e.target.value })}
                      placeholder="Containment action"
                      className="rounded-lg border border-portal-border bg-black/50 px-2.5 py-1.5 text-white"
                    />
                  </div>
                  <input
                    value={responseForm.timeline_note}
                    onChange={(e) => setResponseForm({ ...responseForm, timeline_note: e.target.value })}
                    placeholder="Investigator timeline entry..."
                    className="w-full rounded-lg border border-portal-border bg-black/50 px-3 py-1.5 text-white"
                  />
                  <label className="flex items-center gap-2 text-slate-300">
                    <input
                      type="checkbox"
                      checked={responseForm.suspend_sim_customer}
                      onChange={(e) => setResponseForm({ ...responseForm, suspend_sim_customer: e.target.checked })}
                    />
                    Contain synthetic customer account &amp; revoke active sessions (Simulation Only)
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => setConfirmContain(true)}
                      className="rounded-lg bg-red-600 px-3.5 py-1.5 font-bold text-white hover:bg-red-500"
                    >
                      Apply Response Transition
                    </button>
                    <button
                      type="button"
                      onClick={() => loadIncidentReport(selectedIncident.incident_id)}
                      className="rounded-lg border border-portal-border bg-black/40 px-3.5 py-1.5 font-semibold text-slate-200 hover:border-red-400"
                    >
                      Generate Forensic Report
                    </button>
                  </div>
                </div>

                {/* Forensic Report Preview & Investigator Sign-Off (Feature 19) */}
                {incidentReport && (
                  <div className="space-y-2 rounded-xl border border-red-400/40 bg-black/50 p-4 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-red-300">
                        {incidentReport.report_type} — {incidentReport.approval.status}
                      </span>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={async () => {
                            await api.post(`/api/v1/forensics/incidents/${selectedIncident.incident_id}/approve-report`);
                            await loadIncidentReport(selectedIncident.incident_id);
                            loadData();
                          }}
                          className="rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-bold text-white"
                        >
                          Approve &amp; Sign Off
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const blob = new Blob([JSON.stringify(incidentReport, null, 2)], { type: "application/json" });
                            const url = URL.createObjectURL(blob);
                            const a = document.createElement("a");
                            a.href = url;
                            a.download = `${incidentReport.incident_ref}-forensic-report.json`;
                            a.click();
                            URL.revokeObjectURL(url);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-portal-border px-2.5 py-1 text-[11px]"
                        >
                          <Download className="h-3 w-3" /> Export JSON
                        </button>
                      </div>
                    </div>
                    <pre className="max-h-48 overflow-auto font-mono text-[10px] text-slate-300">
                      {JSON.stringify(incidentReport, null, 2)}
                    </pre>
                  </div>
                )}

                {/* AI Forensics Assistant */}
                <div className="space-y-2 rounded-xl border border-portal-border bg-black/30 p-3.5 text-xs">
                  <h4 className="flex items-center gap-1.5 font-bold text-red-200">
                    <Sparkles className="h-4 w-4" /> AI Forensics Draft Assistant (Evidence-Cited)
                  </h4>
                  <div className="flex gap-2">
                    <input
                      value={aiPrompt}
                      onChange={(e) => setAiPrompt(e.target.value)}
                      className="flex-1 rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-white"
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await api.post("/api/v1/ai/assist", {
                          prompt: aiPrompt,
                          incident_id: selectedIncident.incident_id,
                        });
                        setAiDraft(res);
                      }}
                      className="rounded-lg bg-red-600 px-3 py-1.5 font-bold text-white"
                    >
                      Draft
                    </button>
                  </div>
                  {aiDraft && (
                    <div className="whitespace-pre-wrap rounded-lg border border-portal-border bg-black/50 p-3 text-slate-200">
                      {aiDraft.response_markdown}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-portal-border bg-portal-surface p-8 text-center text-xs text-slate-400">
                Select an incident from the queue or run a Threat Simulation scenario.
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "evidence" && (
        <div className="space-y-6">
          {/* Collect Evidence Snapshot (Features 13, 14) */}
          {selectedIncident && (
            <form
              onSubmit={collectEvidence}
              className="flex flex-wrap items-center gap-3 rounded-xl border border-portal-border bg-portal-surface p-4 text-xs"
            >
              <span className="font-mono font-bold text-red-300">Incident: {selectedIncident.incident_ref}</span>
              <input
                value={evDesc}
                onChange={(e) => setEvDesc(e.target.value)}
                required
                className="flex-1 rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-white"
              />
              <button type="submit" className="rounded-lg bg-red-600 px-4 py-1.5 font-bold text-white hover:bg-red-500">
                Preserve SHA-256 Evidence Snapshot
              </button>
            </form>
          )}

          {/* Evidence Vault & Chain of Custody (Features 14, 15) */}
          <div className="space-y-3">
            <h3 className="font-display text-sm font-bold text-red-200">
              Forensic Evidence Vault &amp; Chain-of-Custody Ledger
            </h3>
            {evidence.map((ev) => (
              <div key={ev.evidence_id} className="rounded-xl border border-portal-border bg-portal-surface p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-red-300">{ev.evidence_ref}</span>
                      <span className="rounded bg-black/40 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                        Event: {ev.source_event_id}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          ev.is_verified ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/20 text-red-300"
                        }`}
                      >
                        {ev.is_verified ? "SHA-256 VERIFIED" : "INTEGRITY WARNING"}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-300">{ev.description}</p>
                    <div className="mt-2">
                      <EvidenceHash digest={ev.sha256_digest} />
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => verifyEvidence(ev.evidence_id)}
                      className="rounded-lg border border-emerald-400/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
                    >
                      Verify SHA-256 Now
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadEvidence(ev.evidence_id, ev.evidence_ref)}
                      className="inline-flex items-center gap-1 rounded-lg border border-portal-border bg-black/40 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-red-400"
                    >
                      <Download className="h-3.5 w-3.5" /> Export Bundle
                    </button>
                  </div>
                </div>

                {verifyFeedback[ev.evidence_id] && (
                  <div className="rounded-lg border border-emerald-400/40 bg-emerald-950/30 p-2 font-mono text-[11px] text-emerald-200">
                    Recomputed SHA-256: {verifyFeedback[ev.evidence_id].computed_sha256} —{" "}
                    {verifyFeedback[ev.evidence_id].integrity_verified ? "MATCH CONFIRMED" : "MISMATCH"}
                  </div>
                )}

                <div className="border-t border-portal-border pt-2">
                  <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Chain of Custody ({ev.custody_chain?.length || 0} events)
                  </div>
                  <div className="space-y-1">
                    {(ev.custody_chain || []).map((c: any) => (
                      <div key={c.custody_id} className="flex flex-wrap justify-between text-[11px] text-slate-300">
                        <span>
                          <span className="font-mono text-red-300">{c.action.toUpperCase()}</span> by role:{c.actor_role} — {c.notes}
                        </span>
                        <span className="font-mono text-slate-400">{new Date(c.occurred_at).toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>

          {/* Cryptographic Audit Chain Verification (Feature 16) */}
          {auditVerify && (
            <div className="rounded-xl border border-portal-border bg-portal-surface p-4 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-bold text-red-200">
                  Immutable-Style Hash-Chained Audit Verification
                </h3>
                <button
                  type="button"
                  onClick={loadData}
                  className="rounded-lg border border-portal-border px-2.5 py-1 text-xs hover:border-red-400"
                >
                  Re-Verify Chain
                </button>
              </div>
              <div className="grid gap-2 sm:grid-cols-3 font-mono">
                <div className="rounded bg-black/40 p-2">Total Entries: {auditVerify.total_events}</div>
                <div className="rounded bg-black/40 p-2 text-emerald-300">
                  Chain Status: {auditVerify.chain_intact ? "INTACT" : "BROKEN"}
                </div>
                <div className="rounded bg-black/40 p-2">Latest Hash: {auditVerify.latest_hash?.slice(0, 18)}...</div>
              </div>
              <p className="text-[11px] text-slate-400">{auditVerify.limitation_note}</p>
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={confirmContain}
        title="Confirm Incident Response Update"
        message={
          responseForm.suspend_sim_customer
            ? "This will transition the incident phase and place the synthetic customer account in simulated containment (revoking active sessions)."
            : "This will transition the incident phase and append an audited timeline entry."
        }
        danger
        onConfirm={applyIncidentUpdate}
        onCancel={() => setConfirmContain(false)}
      />
    </AppShell>
  );
}
