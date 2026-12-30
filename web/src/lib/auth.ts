const TOKEN_KEY = "threatx_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

function mockAutoToken(): boolean {
  if (typeof process === "undefined") return false;
  return process.env.NEXT_PUBLIC_MOCK === "1" && process.env.NEXT_PUBLIC_E2E !== "1";
}

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export function decodeSession(token: string): { sub: string; exp: number } | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))) as { sub?: string; exp?: number };
    const exp = typeof payload.exp === "number" ? payload.exp : 0;
    if (exp * 1000 <= Date.now()) return null;
    return { sub: payload.sub ?? "administrator", exp };
  } catch {
    return null;
  }
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    const raw = localStorage.getItem(TOKEN_KEY) ?? (mockAutoToken() ? "mock-demo" : null);
    if (!raw) return null;
    if (raw === "mock-demo") return raw;
    const session = decodeSession(raw);
    if (!session) {
      this.clearToken();
      return null;
    }
    return raw;
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=1; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    const secure = typeof window !== "undefined" && window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0; SameSite=Lax${secure}`;
  },

  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    if (token === "mock-demo") {
      return { id: "1", name: "administrator", username: "administrator", email: "", avatar: "", role: "operator" };
    }
    const session = decodeSession(token);
    if (!session) return null;
    const username = session.sub;
    return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
  },
};