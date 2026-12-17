import React, { Suspense, lazy, useEffect, useState } from "react";
import { api, AuthUser } from "./api/client";
import { LoginPortal } from "./portals/auth/LoginPortal";

const AdminPortal = lazy(() =>
  import("./portals/admin/AdminPortal").then((m) => ({ default: m.AdminPortal })),
);
const AnalystPortal = lazy(() =>
  import("./portals/analyst/AnalystPortal").then((m) => ({ default: m.AnalystPortal })),
);
const CustomerPortal = lazy(() =>
  import("./portals/customer/CustomerPortal").then((m) => ({ default: m.CustomerPortal })),
);
const ForensicsPortal = lazy(() =>
  import("./portals/forensics/ForensicsPortal").then((m) => ({ default: m.ForensicsPortal })),
);

export function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);

  useEffect(() => {
    const restore = async () => {
      if (!api.getAccessToken()) {
        setCheckingSession(false);
        return;
      }
      try {
        const me = await api.get<AuthUser>("/api/v1/auth/me");
        setUser(me);
      } catch {
        api.setTokens(null, null);
        setUser(null);
      } finally {
        setCheckingSession(false);
      }
    };
    restore();
  }, []);

  const handleLogout = async () => {
    try {
      await api.post("/api/v1/auth/logout");
    } catch {
      // ignore if already expired
    }
    api.setTokens(null, null);
    setUser(null);
  };

  if (checkingSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-xs font-mono text-sky-300">
        Verifying SENTINEL BANK session...
      </div>
    );
  }

  if (!user) {
    return <LoginPortal onAuthenticated={setUser} />;
  }

  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-slate-950 text-xs font-mono text-sky-300">
          Loading {user.role.toUpperCase()} portal...
        </div>
      }
    >
      {user.role === "admin" && <AdminPortal user={user} onLogout={handleLogout} />}
      {user.role === "analyst" && <AnalystPortal user={user} onLogout={handleLogout} />}
      {user.role === "customer" && <CustomerPortal user={user} onLogout={handleLogout} />}
      {user.role === "forensics" && <ForensicsPortal user={user} onLogout={handleLogout} />}
    </Suspense>
  );
}

export default App;
