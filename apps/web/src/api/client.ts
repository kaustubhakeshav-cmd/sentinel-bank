export type UserRole = "admin" | "analyst" | "customer" | "forensics";

export interface AuthUser {
  user_id: string;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  capabilities: string[];
  mfa_enabled: boolean;
  customer_id: string | null;
}

export interface ApiError extends Error {
  status?: number;
}

class ApiClient {
  private accessToken: string | null = sessionStorage.getItem("sb_access_token");
  private refreshToken: string | null = sessionStorage.getItem("sb_refresh_token");

  setTokens(access: string | null, refresh: string | null) {
    this.accessToken = access;
    this.refreshToken = refresh;
    if (access) sessionStorage.setItem("sb_access_token", access);
    else sessionStorage.removeItem("sb_access_token");
    if (refresh) sessionStorage.setItem("sb_refresh_token", refresh);
    else sessionStorage.removeItem("sb_refresh_token");
  }

  getAccessToken(): string | null {
    return this.accessToken;
  }

  async request<T = any>(path: string, options: RequestInit = {}, retry = true): Promise<T> {
    const headers: Record<string, string> = {
      ...(options.headers as Record<string, string> | undefined),
    };
    if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (this.accessToken) {
      headers["Authorization"] = `Bearer ${this.accessToken}`;
    }

    const res = await fetch(path, {
      ...options,
      headers,
      credentials: "include",
    });

    if (res.status === 401 && retry && this.refreshToken && !path.includes("/auth/login")) {
      const refreshed = await this.tryRefresh();
      if (refreshed) {
        return this.request<T>(path, options, false);
      }
    }

    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const errJson = await res.json();
        detail = errJson.detail || detail;
      } catch {
        // ignore non-json
      }
      const err: ApiError = new Error(detail);
      err.status = res.status;
      throw err;
    }

    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      return res.json() as Promise<T>;
    }
    return (await res.text()) as unknown as T;
  }

  private async tryRefresh(): Promise<boolean> {
    try {
      const res = await fetch("/api/v1/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ refresh_token: this.refreshToken }),
      });
      if (!res.ok) {
        this.setTokens(null, null);
        return false;
      }
      const data = await res.json();
      this.setTokens(data.access_token, data.refresh_token);
      return true;
    } catch {
      return false;
    }
  }

  get<T = any>(path: string) {
    return this.request<T>(path, { method: "GET" });
  }

  post<T = any>(path: string, body?: unknown) {
    return this.request<T>(path, {
      method: "POST",
      body: body instanceof FormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  put<T = any>(path: string, body?: unknown) {
    return this.request<T>(path, {
      method: "PUT",
      body: JSON.stringify(body ?? {}),
    });
  }

  patch<T = any>(path: string, body?: unknown) {
    return this.request<T>(path, {
      method: "PATCH",
      body: JSON.stringify(body ?? {}),
    });
  }

  del<T = any>(path: string) {
    return this.request<T>(path, { method: "DELETE" });
  }
}

export const api = new ApiClient();
