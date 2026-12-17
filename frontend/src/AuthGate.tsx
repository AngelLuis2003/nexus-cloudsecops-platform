import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import App from "./App";

type AuthenticatedUser = { id: string; email: string; role: string; is_active: boolean };
type AuthState = "checking" | "signed-out" | "signed-in";

const API_BASE_URL = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
const TOKEN_KEY = "nexus_access_token";

export default function AuthGate() {
  const [state, setState] = useState<AuthState>("checking");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const token = sessionStorage.getItem(TOKEN_KEY);
    if (!token) {
      setState("signed-out");
      return;
    }
    fetch(`${API_BASE_URL}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(async response => {
        if (!response.ok) throw new Error("Your session expired. Sign in again.");
        return response.json() as Promise<AuthenticatedUser>;
      })
      .then(current => {
        setUser(current);
        setState("signed-in");
      })
      .catch(() => {
        sessionStorage.removeItem(TOKEN_KEY);
        setState("signed-out");
      });
  }, []);

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const response = await fetch(`${API_BASE_URL}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Unable to sign in.");
      sessionStorage.setItem(TOKEN_KEY, result.access_token);
      const profile = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
        headers: { Authorization: `Bearer ${result.access_token}` },
      });
      if (!profile.ok) throw new Error("The access token could not be validated.");
      setUser(await profile.json() as AuthenticatedUser);
      setPassword("");
      setState("signed-in");
    } catch (cause) {
      sessionStorage.removeItem(TOKEN_KEY);
      setError(cause instanceof Error ? cause.message : "Unable to sign in.");
    } finally {
      setSubmitting(false);
    }
  }

  function signOut() {
    sessionStorage.removeItem(TOKEN_KEY);
    setUser(null);
    setPassword("");
    setState("signed-out");
  }

  if (state === "checking") {
    return <main className="auth-shell"><div className="auth-card"><div className="auth-brand-mark">NX</div><p>Verifying secure session...</p></div></main>;
  }

  if (state === "signed-out") {
    return (
      <main className="auth-shell">
        <form className="auth-card" onSubmit={signIn}>
          <div className="auth-brand-mark">NX</div>
          <div className="auth-eyebrow">NEXUS CLOUDSECOPS PLATFORM</div>
          <h1>Secure <span>sign in</span></h1>
          <p className="auth-description">Authenticate to access your security operations workspace.</p>
          <label htmlFor="nexus-email">EMAIL ADDRESS</label>
          <input id="nexus-email" type="email" autoComplete="username" value={email} onChange={event => setEmail(event.target.value)} required />
          <label htmlFor="nexus-password">PASSWORD</label>
          <input id="nexus-password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required />
          {error && <div className="auth-error" role="alert">{error}</div>}
          <button type="submit" disabled={submitting}>{submitting ? "AUTHENTICATING..." : "SIGN IN SECURELY"}</button>
          <div className="auth-footnote"><span/> JWT AUTHENTICATION · SESSION-ONLY TOKEN</div>
        </form>
      </main>
    );
  }

  return (
    <>
      <div className="auth-session-bar">
        <span><i/> AUTHENTICATED · {user?.email} · {user?.role.toUpperCase()}</span>
        <button type="button" onClick={signOut}>Sign out</button>
      </div>
      <App currentUserRole={user?.role ?? "viewer"} />
    </>
  );
}
