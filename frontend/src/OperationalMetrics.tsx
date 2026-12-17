import { useCallback, useEffect, useState } from "react";
import { Activity, Clock3, Gauge, RefreshCw, Server, ShieldCheck } from "lucide-react";
import { apiFetch } from "./api";

type OperationalMetricsResponse = {
  status: string;
  generated_at: string;
  uptime_seconds: number;
  requests_total: number;
  requests_in_sample_window: number;
  status_counts: Record<string, number>;
  average_latency_ms: number;
  p95_latency_ms: number;
};

const API_BASE_URL = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "Unavailable";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return days > 0 ? `${days}d ${hours}h ${minutes}m` : hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m ${Math.floor(seconds % 60)}s`;
}

export default function OperationalMetrics() {
  const [metrics, setMetrics] = useState<OperationalMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadMetrics = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(API_BASE_URL + "/api/v1/operations/metrics");
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || `Metrics request failed (${response.status})`);
      if (typeof data.requests_total !== "number" || typeof data.status_counts !== "object" || data.status_counts === null) {
        throw new Error("Unexpected operational metrics response.");
      }
      setMetrics(data as OperationalMetricsResponse);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load operational metrics.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadMetrics(); }, [loadMetrics]);

  const statusEntries = Object.entries(metrics?.status_counts ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const maxStatusCount = Math.max(1, ...statusEntries.map(([, count]) => count));

  return (
    <section className="inventory-view operations-metrics-view">
      <section className="welcome-row">
        <div>
          <div className="eyebrow"><span className="eyebrow-line"/> PLATFORM OPERATIONS / SERVICE HEALTH</div>
          <h1>Operations <em>Metrics</em></h1>
          <p>Inspect API request volume, response latency, and HTTP status distribution.</p>
        </div>
        <div className="date-chip"><Activity size={15}/> API OBSERVABILITY <span className="live-dot"/> ADMIN ONLY</div>
      </section>

      {error && <div className="inventory-state error-state" role="alert"><ShieldCheck size={18}/><div><b>Unable to load operational metrics</b><small>{error}</small></div><button className="subtle-button" onClick={() => void loadMetrics()}>Retry</button></div>}

      <section className="inventory-summary">
        <article className="metric-card"><div className="metric-top"><span>Total requests</span><div className="metric-icon cyan"><Activity size={17}/></div></div><div className="metric-value">{loading && !metrics ? "—" : (metrics?.requests_total ?? 0).toLocaleString()}</div><div className="metric-change"><span className="change-good">Since process start</span><span>API requests observed</span></div><div className="metric-accent cyan"/></article>
        <article className="metric-card"><div className="metric-top"><span>Average latency</span><div className="metric-icon green"><Gauge size={17}/></div></div><div className="metric-value">{metrics ? metrics.average_latency_ms.toFixed(2) : "—"}<small> ms</small></div><div className="metric-change"><span>Recent sample window</span><span>{metrics?.requests_in_sample_window ?? 0} samples</span></div><div className="metric-accent green"/></article>
        <article className="metric-card"><div className="metric-top"><span>95th percentile</span><div className="metric-icon amber"><Clock3 size={17}/></div></div><div className="metric-value">{metrics ? metrics.p95_latency_ms.toFixed(2) : "—"}<small> ms</small></div><div className="metric-change"><span>Latency threshold</span><span>p95 response time</span></div><div className="metric-accent amber"/></article>
        <article className="metric-card"><div className="metric-top"><span>Process uptime</span><div className="metric-icon cyan"><Server size={17}/></div></div><div className="metric-value">{metrics ? formatDuration(metrics.uptime_seconds) : "—"}</div><div className="metric-change"><span className="change-good">Current API process</span><span>since last restart</span></div><div className="metric-accent cyan"/></article>
      </section>

      <section className="operations-status-grid">
        <div className="panel inventory-panel">
          <div className="panel-heading inventory-heading"><div><h3>HTTP response distribution</h3><p>Responses recorded by this API process</p></div><button className="subtle-button" onClick={() => void loadMetrics()} disabled={loading}><RefreshCw size={14} className={loading ? "spin" : ""}/> Refresh</button></div>
          {loading && !metrics ? <div className="inventory-state"><span className="loader-dot"/> Loading metrics...</div> :
            statusEntries.length === 0 ? <div className="inventory-state">No HTTP requests have been recorded yet.</div> :
            <div style={{padding:"4px 20px 16px"}}>{statusEntries.map(([status, count]) => <div className="status-row" key={status}><span className="status-code">{status}</span><div className="status-bar"><span style={{width:`${Math.max(2, count / maxStatusCount * 100)}%`}}/></div><strong style={{textAlign:"right"}}>{count.toLocaleString()}</strong></div>)}</div>}
          <div className="inventory-footnote"><span><i className="live-dot"/> METRICS API CONNECTED</span><span>{statusEntries.length} HTTP STATUS CODES</span></div>
        </div>

        <div className="panel inventory-panel">
          <div className="panel-heading inventory-heading"><div><h3>Collection details</h3><p>Scope and freshness of the current metrics</p></div></div>
          <div style={{padding:"18px 20px",display:"grid",gap:16}}>
            <div className="operations-meta"><span>STATUS</span><strong style={{color:"#65dfb4"}}>{metrics?.status?.toUpperCase() ?? "UNKNOWN"}</strong></div>
            <div className="operations-meta"><span>SAMPLE WINDOW</span><strong>{(metrics?.requests_in_sample_window ?? 0).toLocaleString()} / 2,000 recent requests</strong></div>
            <div className="operations-meta"><span>GENERATED</span><strong>{metrics?.generated_at ? new Date(metrics.generated_at).toLocaleString() : "Not available"}</strong></div>
            <div className="operations-note">These diagnostics are held in memory by the current API process. They reset on restart and are not aggregated across multiple instances. They are not a durable monitoring or billing source.</div>
          </div>
        </div>
      </section>
    </section>
  );
}
