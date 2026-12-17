import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { apiFetch } from "./api";
import { RefreshCw, ShieldCheck, UserPlus, Users, UserX } from "lucide-react";

type ManagedUser = { id: string; email: string; role: "admin" | "analyst" | "viewer"; is_active: boolean; created_at: string };

const API_BASE_URL = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";

export default function UserManagement() {
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<ManagedUser["role"]>("analyst");

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(API_BASE_URL + "/api/v1/users");
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to load user accounts.");
      setUsers(data);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load user accounts.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadUsers(); }, [loadUsers]);

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true); setError(""); setNotice("");
    try {
      const response = await apiFetch(API_BASE_URL + "/api/v1/users", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, role }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to create account.");
      setEmail(""); setPassword(""); setRole("analyst");
      setNotice("User account created successfully.");
      await loadUsers();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create account.");
    } finally { setSaving(false); }
  }

  async function updateUser(user: ManagedUser, changes: Partial<Pick<ManagedUser, "role" | "is_active">>) {
    setError(""); setNotice("");
    try {
      const response = await apiFetch(API_BASE_URL + "/api/v1/users/" + encodeURIComponent(user.id), {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(changes),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to update account.");
      setNotice("Access settings updated for " + user.email + ".");
      await loadUsers();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update account.");
    }
  }

  return (
    <section className="inventory-view user-management-view">
      <section className="welcome-row">
        <div><div className="eyebrow"><span className="eyebrow-line"/> IDENTITY / ACCESS GOVERNANCE</div><h1>User <em>Management</em></h1><p>Create accounts and manage access to the NEXUS security workspace.</p></div>
        <div className="date-chip"><ShieldCheck size={15}/> ROLE-BASED ACCESS <span className="live-dot"/> ADMIN ONLY</div>
      </section>
      <section className="inventory-summary">
        <article className="metric-card"><div className="metric-top"><span>Total accounts</span><div className="metric-icon cyan"><Users size={17}/></div></div><div className="metric-value">{users.length}</div><div className="metric-change"><span className="change-good">Registered</span><span>platform identities</span></div><div className="metric-accent cyan"/></article>
        <article className="metric-card"><div className="metric-top"><span>Administrators</span><div className="metric-icon amber"><ShieldCheck size={17}/></div></div><div className="metric-value">{users.filter(user => user.role === "admin" && user.is_active).length}</div><div className="metric-change"><span className="change-good">Active</span><span>privileged accounts</span></div><div className="metric-accent amber"/></article>
        <article className="metric-card"><div className="metric-top"><span>Analysts</span><div className="metric-icon cyan"><Users size={17}/></div></div><div className="metric-value">{users.filter(user => user.role === "analyst" && user.is_active).length}</div><div className="metric-change"><span>Operational</span><span>read / write access</span></div><div className="metric-accent cyan"/></article>
        <article className="metric-card"><div className="metric-top"><span>Viewers</span><div className="metric-icon green"><UserX size={17}/></div></div><div className="metric-value">{users.filter(user => user.role === "viewer" && user.is_active).length}</div><div className="metric-change"><span>Read-only</span><span>active accounts</span></div><div className="metric-accent green"/></article>
      </section>
      <section className="panel inventory-panel">
        <div className="panel-heading inventory-heading"><div><h3>Provision a user</h3><p>New accounts require a strong password and an explicit role.</p></div></div>
        <form className="user-create-form" onSubmit={createUser}>
          <label>Email address<input type="email" value={email} onChange={event => setEmail(event.target.value)} autoComplete="off" required placeholder="name@company.com"/></label>
          <label>Temporary password<input type="password" value={password} onChange={event => setPassword(event.target.value)} minLength={12} maxLength={256} autoComplete="new-password" required placeholder="At least 12 characters"/></label>
          <label>Role<select value={role} onChange={event => setRole(event.target.value as ManagedUser["role"])}><option value="analyst">Analyst · Read and write</option><option value="viewer">Viewer · Read only</option><option value="admin">Admin · Full access</option></select></label>
          <button className="subtle-button primary-risk-action" type="submit" disabled={saving || password.length < 12}><UserPlus size={14}/>{saving ? "Creating..." : "Create account"}</button>
        </form>
      </section>
      <section className="panel inventory-panel">
        <div className="panel-heading inventory-heading"><div><h3>Platform accounts</h3><p>Role changes and account status are recorded in the audit trail.</p></div><button className="subtle-button" onClick={() => void loadUsers()} disabled={loading}><RefreshCw size={14} className={loading ? "spin" : ""}/> Refresh</button></div>
        {error && <div className="auth-error" role="alert">{error}</div>}
        {notice && <div className="user-management-notice" role="status">{notice}</div>}
        <div className="table-wrap"><table><thead><tr><th>ACCOUNT</th><th>ROLE</th><th>STATUS</th><th>CREATED</th><th>ACCESS CONTROL</th></tr></thead><tbody>
          {loading ? <tr><td colSpan={5} className="muted-cell">Loading accounts...</td></tr> : users.map(user => <tr key={user.id}>
            <td className="asset-name">{user.email}</td>
            <td><select className="incident-select" aria-label={"Role for " + user.email} value={user.role} onChange={event => void updateUser(user, { role: event.target.value as ManagedUser["role"] })}><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="viewer">Viewer</option></select></td>
            <td><span className={user.is_active ? "remediation-status in-progress" : "remediation-status"}><i/>{user.is_active ? "Active" : "Disabled"}</span></td>
            <td className="muted-cell">{new Date(user.created_at).toLocaleDateString()}</td>
            <td><button className="row-action" type="button" disabled={user.role === "admin" && users.filter(item => item.role === "admin" && item.is_active).length === 1} aria-label={(user.is_active ? "Disable " : "Enable ") + user.email} title={user.is_active ? "Disable account" : "Enable account"} onClick={() => void updateUser(user, { is_active: !user.is_active })}>{user.is_active ? <UserX size={15}/> : <ShieldCheck size={15}/>}</button></td>
          </tr>)}
          {!loading && users.length === 0 && <tr><td colSpan={5} className="muted-cell">No accounts found.</td></tr>}
        </tbody></table></div>
        <div className="inventory-footnote"><span><i className="live-dot"/> IDENTITY API CONNECTED</span><span>LAST ACTIVE ADMINISTRATOR IS PROTECTED</span></div>
      </section>
    </section>
  );
}
