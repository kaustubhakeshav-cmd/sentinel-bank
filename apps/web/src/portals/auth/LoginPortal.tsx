import React, { useState } from "react";
import { motion } from "framer-motion";
import {
  Activity,
  Brain,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wallet,
} from "lucide-react";
import { api, AuthUser } from "../../api/client";
import { ErrorPanel, PortalBackground } from "../../components/shared";

const DEMO_PERSONAS = [
  {
    role: "admin",
    username: "admin",
    title: "01. Bank Admin",
    subtitle: "Command Centre",
    theme: "border-cyan-500/40 bg-cyan-950/30 hover:border-cyan-400 text-cyan-200",
    icon: <Activity className="h-5 w-5 text-cyan-400" />,
    desc: "RBAC matrix, session revocation, system/DB health, ML status & audit logs",
  },
  {
    role: "analyst",
    username: "analyst",
    title: "02. Fraud Analyst",
    subtitle: "Intelligence Lab",
    theme: "border-fuchsia-500/40 bg-fuchsia-950/30 hover:border-fuchsia-400 text-fuchsia-200",
    icon: <Brain className="h-5 w-5 text-fuchsia-400" />,
    desc: "Isolation Forest vs LOF/RF, feature contributions, cases & AI summaries",
  },
  {
    role: "customer",
    username: "customer",
    title: "03. Customer",
    subtitle: "Secure Banking",
    theme: "border-emerald-500/40 bg-emerald-950/30 hover:border-emerald-400 text-emerald-200",
    icon: <Wallet className="h-5 w-5 text-emerald-400" />,
    desc: "Personal balance, transfers, TOTP MFA enrollment, scorecard & alerts",
  },
  {
    role: "forensics",
    username: "forensics",
    title: "04. Cyber Forensics",
    subtitle: "Investigation Centre",
    theme: "border-red-500/40 bg-red-950/30 hover:border-red-400 text-red-200",
    icon: <ShieldAlert className="h-5 w-5 text-red-400" />,
    desc: "Threat Simulation Lab, attack topology, SHA-256 evidence & chain of custody",
  },
];

export function LoginPortal({ onAuthenticated }: { onAuthenticated: (user: AuthUser) => void }) {
  const [username, setUsername] = useState("forensics");
  const [password, setPassword] = useState("SentinelDemo!2026");
  const [showPassword, setShowPassword] = useState(false);
  const [copiedDemoPw, setCopiedDemoPw] = useState(false);
  const [deviceLabel, setDeviceLabel] = useState("Sentinel Analyst Workstation");
  const [locationBucket, setLocationBucket] = useState("IN-MH");
  const [challengeSessionId, setChallengeSessionId] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState("");
  const [recoveryNotice, setRecoveryNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submitLogin = async (overrideUser?: string, overridePass?: string) => {
    setError(null);
    setLoading(true);
    try {
      const u = (overrideUser ?? username).trim();
      const p = overridePass ?? password;
      const res = await api.post("/api/v1/auth/login", {
        username: u,
        password: p,
        device_label: deviceLabel,
        device_fingerprint: `fp-${u.toLowerCase()}-browser`,
        location_bucket: locationBucket,
      });
      if (res.mfa_required) {
        setChallengeSessionId(res.challenge_session_id);
      } else {
        api.setTokens(res.access_token, res.refresh_token);
        onAuthenticated(res.user);
      }
    } catch (err: any) {
      setError(err.message || "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  const submitMfaChallenge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challengeSessionId) return;
    setError(null);
    setLoading(true);
    try {
      const res = await api.post("/api/v1/auth/mfa/verify-login", {
        challenge_session_id: challengeSessionId,
        code: mfaCode,
      });
      api.setTokens(res.access_token, res.refresh_token);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err.message || "MFA verification failed");
    } finally {
      setLoading(false);
    }
  };

  const submitRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecoveryNotice(null);
    try {
      const res = await api.post("/api/v1/auth/recovery-request", { email: recoveryEmail });
      setRecoveryNotice(res.message);
    } catch (err: any) {
      setRecoveryNotice(err.message || "Could not submit recovery request");
    }
  };

  return (
    <div data-portal="auth" className="relative min-h-screen bg-portal-bg px-4 py-8 text-portal-text">
      <PortalBackground portal="auth" />

      <div className="relative z-10 mx-auto max-w-6xl">
        <div className="mb-6 rounded-xl border border-cyan-500/30 bg-cyan-950/30 px-4 py-2 text-center text-xs text-cyan-100">
          <strong>ACADEMIC PROTOTYPE:</strong> Synthetic online banking records and simulated cyberattack telemetry only.
          Built on Isolation Forest + LOF + Random Forest + OWASP ASVS 5.0.0 controls.
        </div>

        <div className="grid gap-8 lg:grid-cols-12">
          {/* Left Hero & 4 Portal Overview */}
          <div className="space-y-6 lg:col-span-7">
            <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}>
              <div className="inline-flex items-center gap-2 rounded-full border border-sky-400/30 bg-sky-500/10 px-3 py-1 text-xs font-mono text-sky-300">
                <ShieldCheck className="h-4 w-4" />
                SENTINEL BANK PLATFORM v1.0
              </div>
              <h1 className="mt-4 font-display text-3xl font-bold tracking-tight text-white sm:text-4xl">
                Online Banking Fraud Pattern Analysis &amp; Cyber Forensics
              </h1>
              <p className="mt-3 text-sm leading-relaxed text-slate-300">
                One unified identity provider routing to four distinct, server-authorized portals. Every transaction
                flows into PostgreSQL/SQLite, triggers chronological behavioural feature engineering &amp; Isolation Forest
                anomaly scoring, emits real-time WebSocket alerts, and preserves SHA-256 forensic evidence.
              </p>
            </motion.div>

            <div>
              <h2 className="mb-3 flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <span>Seeded Prototype Portals (Quick Launch — Password:</span>
                <span className="inline-flex items-center gap-1.5 rounded bg-sky-500/15 px-2 py-0.5 font-mono normal-case text-sky-300">
                  SentinelDemo!2026
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText("SentinelDemo!2026");
                      setCopiedDemoPw(true);
                      setTimeout(() => setCopiedDemoPw(false), 1500);
                    }}
                    className="rounded p-0.5 hover:bg-sky-500/20"
                    title="Copy demo password"
                    aria-label="Copy demo password"
                  >
                    {copiedDemoPw ? <Check className="h-3 w-3 text-emerald-300" /> : <Copy className="h-3 w-3" />}
                  </button>
                </span>
                <span>)</span>
              </h2>
              <div className="grid gap-3 sm:grid-cols-2">
                {DEMO_PERSONAS.map((p) => (
                  <button
                    key={p.role}
                    type="button"
                    onClick={() => {
                      setUsername(p.username);
                      setPassword("SentinelDemo!2026");
                      submitLogin(p.username, "SentinelDemo!2026");
                    }}
                    className={`group rounded-2xl border p-4 text-left transition-all ${p.theme}`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-display text-sm font-bold">{p.title}</span>
                      {p.icon}
                    </div>
                    <div className="text-xs font-semibold opacity-90">{p.subtitle}</div>
                    <p className="mt-2 text-[11px] leading-relaxed text-slate-300">{p.desc}</p>
                    <div className="mt-3 inline-flex items-center gap-1 font-mono text-[11px] opacity-80 group-hover:opacity-100">
                      <UserCheck className="h-3.5 w-3.5" /> Sign in as @{p.username}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Right Sign-In & MFA Card */}
          <div className="lg:col-span-5">
            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              className="rounded-2xl border border-portal-border bg-portal-surface p-6 shadow-2xl backdrop-blur-xl"
            >
              <div className="flex items-center gap-3 border-b border-portal-border pb-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/20 text-sky-300">
                  <Lock className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="font-display text-lg font-bold text-white">
                    {challengeSessionId ? "Two-Factor Verification" : "Unified Secure Sign-In"}
                  </h2>
                  <p className="text-xs text-slate-400">
                    Argon2id · Rotating Refresh Tokens · Server RBAC
                  </p>
                </div>
              </div>

              {error && (
                <div className="mt-4">
                  <ErrorPanel message={error} />
                </div>
              )}

              {!challengeSessionId ? (
                <form
                  className="mt-5 space-y-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    submitLogin();
                  }}
                >
                  <div>
                    <label className="block text-xs font-semibold text-slate-300">Username or Email</label>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      autoCapitalize="none"
                      autoCorrect="off"
                      required
                      className="mt-1.5 w-full rounded-xl border border-slate-700 bg-black/40 px-3.5 py-2.5 text-sm text-white focus:border-sky-400 focus:outline-none"
                      placeholder="admin, analyst, customer, or forensics"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-300">Password</label>
                    <div className="relative mt-1.5">
                      <input
                        type={showPassword ? "text" : "password"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        required
                        className="w-full rounded-xl border border-slate-700 bg-black/40 px-3.5 py-2.5 pr-10 text-sm text-white focus:border-sky-400 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-sky-300"
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400">Device Context (Sim)</label>
                      <input
                        type="text"
                        value={deviceLabel}
                        onChange={(e) => setDeviceLabel(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-black/30 px-2.5 py-1.5 text-xs text-slate-200"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400">Region Bucket (Sim)</label>
                      <select
                        value={locationBucket}
                        onChange={(e) => setLocationBucket(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-black/30 px-2.5 py-1.5 text-xs text-slate-200"
                      >
                        <option value="IN-MH">IN-MH (Mumbai)</option>
                        <option value="IN-KA">IN-KA (Bengaluru)</option>
                        <option value="IN-DL">IN-DL (Delhi)</option>
                        <option value="SIM-FOREIGN-EU">SIM-FOREIGN-EU</option>
                      </select>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-bold text-slate-950 transition hover:bg-sky-400 disabled:opacity-50"
                  >
                    {loading ? "Authenticating..." : "Authenticate & Enter Portal"}
                  </button>

                  <div className="flex items-center justify-between pt-1 text-xs text-slate-400">
                    <button
                      type="button"
                      onClick={() => setRecoveryOpen((v) => !v)}
                      className="hover:text-sky-300"
                    >
                      Forgot credentials / recovery?
                    </button>
                    <span className="font-mono text-[10px]">OWASP ASVS 5.0.0 Aligned</span>
                  </div>
                </form>
              ) : (
                <form className="mt-5 space-y-4" onSubmit={submitMfaChallenge}>
                  <p className="text-xs text-slate-300">
                    MFA is enabled on this account. Enter your 6-digit TOTP authenticator code or a single-use recovery code.
                  </p>
                  <div>
                    <label className="block text-xs font-semibold text-slate-300">Authenticator / Recovery Code</label>
                    <input
                      type="text"
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                      required
                      placeholder="123456 or SB-XXXX-XXXX"
                      className="mt-1.5 w-full rounded-xl border border-slate-700 bg-black/40 px-3.5 py-2.5 font-mono text-sm text-white focus:border-sky-400 focus:outline-none"
                    />
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setChallengeSessionId(null);
                        setMfaCode("");
                      }}
                      className="rounded-xl border border-slate-700 px-4 py-2.5 text-xs font-semibold text-slate-300"
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      disabled={loading}
                      className="flex-1 rounded-xl bg-sky-500 px-4 py-2.5 text-sm font-bold text-slate-950 hover:bg-sky-400"
                    >
                      {loading ? "Verifying..." : "Verify MFA Challenge"}
                    </button>
                  </div>
                </form>
              )}

              {recoveryOpen && (
                <form onSubmit={submitRecovery} className="mt-4 rounded-xl border border-slate-700 bg-black/30 p-3.5 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-sky-300">
                    <KeyRound className="h-4 w-4" /> Safe Account Recovery Request
                  </div>
                  <input
                    type="email"
                    value={recoveryEmail}
                    onChange={(e) => setRecoveryEmail(e.target.value)}
                    required
                    placeholder="account@sentinelbank.demo"
                    className="w-full rounded-lg border border-slate-700 bg-black/50 px-3 py-1.5 text-xs text-white"
                  />
                  <button
                    type="submit"
                    className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-600"
                  >
                    Submit Recovery Request
                  </button>
                  {recoveryNotice && <p className="text-[11px] text-emerald-300">{recoveryNotice}</p>}
                </form>
              )}
            </motion.div>
          </div>
        </div>
      </div>
    </div>
  );
}
