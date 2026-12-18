import { useEffect, useMemo, useState, type Dispatch, type SetStateAction } from "react";
import { Activity, AlertTriangle, CheckCircle2, Cloud, Database, FileCheck2, RefreshCw, ShieldAlert, Siren, WifiOff } from "lucide-react";
import { apiFetch } from "./api";
import "./SecurityPostureOverview.css";

type Asset = { id: string; name: string; status: string; criticality: string; public_exposure: boolean };
type Vulnerability = { id: string; title: string; severity: string; status: string; asset_name: string; cve: string };
type Threat = { id: string; title: string; severity: string; status: string; asset_name: string };
type Incident = { id: string; title: string; severity: string; status: string; asset_name: string };
type Compliance = { score: number; total_controls: number; implemented: number; partial: number; gaps: number; not_assessed: number };

type LoadState<T> = { data: T | null; loading: boolean; error: string };

const API_BASE_URL = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";

async function load<T>(path: string): Promise<T> {
  const response = await apiFetch(API_BASE_URL + path);
  if (!response.ok) throw new Error("API request failed (" + response.status + ")");
  return response.json() as Promise<T>;
}

function initial<T>(): LoadState<T> {
  return { data: null, loading: true, error: "" };
}

function applyResult<T>(result: PromiseSettledResult<T>, setter: Dispatch<SetStateAction<LoadState<T>>>) {
  if (result.status === "fulfilled") setter({ data: result.value, loading: false, error: "" });
  else setter(current => ({ ...current, loading: false, error: result.reason instanceof Error ? result.reason.message : "Data source unavailable" }));
}

export default function SecurityPostureOverview() {
  const [assets, setAssets] = useState<LoadState<Asset[]>>(initial<Asset[]>);
  const [vulnerabilities, setVulnerabilities] = useState<LoadState<Vulnerability[]>>(initial<Vulnerability[]>);
  const [threats, setThreats] = useState<LoadState<Threat[]>>(initial<Threat[]>);
  const [incidents, setIncidents] = useState<LoadState<Incident[]>>(initial<Incident[]>);
  const [compliance, setCompliance] = useState<LoadState<Compliance>>(initial<Compliance>);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setAssets(current => ({ ...current, loading: true, error: "" }));
    setVulnerabilities(current => ({ ...current, loading: true, error: "" }));
    setThreats(current => ({ ...current, loading: true, error: "" }));
    setIncidents(current => ({ ...current, loading: true, error: "" }));
    setCompliance(current => ({ ...current, loading: true, error: "" }));

    const requests = [
      load<Asset[]>("/api/v1/assets"),
      load<Vulnerability[]>("/api/v1/vulnerabilities"),
      load<Threat[]>("/api/v1/threats"),
      load<Incident[]>("/api/v1/incidents"),
      load<Compliance>("/api/v1/compliance"),
    ] as const;

    Promise.allSettled(requests).then(results => {
      if (cancelled) return;
      applyResult(results[0] as PromiseSettledResult<Asset[]>, setAssets);
      applyResult(results[1] as PromiseSettledResult<Vulnerability[]>, setVulnerabilities);
      applyResult(results[2] as PromiseSettledResult<Threat[]>, setThreats);
      applyResult(results[3] as PromiseSettledResult<Incident[]>, setIncidents);
      applyResult(results[4] as PromiseSettledResult<Compliance>, setCompliance);
    });
    return () => { cancelled = true; };
  }, [refresh]);

  const activeVulnerabilities = useMemo(() => (vulnerabilities.data ?? []).filter(item => !["remediated", "false positive"].includes(item.status.toLowerCase())), [vulnerabilities.data]);
  const activeThreats = useMemo(() => (threats.data ?? []).filter(item => !["resolved", "false positive"].includes(item.status.toLowerCase())), [threats.data]);
  const openIncidents = useMemo(() => (incidents.data ?? []).filter(item => item.status.toLowerCase() !== "resolved"), [incidents.data]);
  const severityCounts = useMemo(() => ["Critical", "High", "Medium", "Low"].map(level => ({
    level,
    count: activeVulnerabilities.filter(item => item.severity.toLowerCase() === level.toLowerCase()).length +
      activeThreats.filter(item => item.severity.toLowerCase() === level.toLowerCase()).length,
  })), [activeVulnerabilities, activeThreats]);
  const maxSeverity = Math.max(1, ...severityCounts.map(item => item.count));
  const allLoaded = [assets, vulnerabilities, threats, incidents, compliance].every(source => source.data !== null && !source.error);
  const loading = [assets, vulnerabilities, threats, incidents, compliance].some(source => source.loading);
  const failures = [
    assets.error && "Asset inventory",
    vulnerabilities.error && "Vulnerability management",
    threats.error && "Threat detection",
    incidents.error && "Incident response",
    compliance.error && "Compliance",
  ].filter(Boolean);

  const metrics = [
    { label: "Cloud assets", value: assets.data?.length, note: assets.data ? assets.data.filter(item => item.status.toLowerCase() === "active").length + " active resources" : assets.error || "Loading source", icon: Cloud, tone: "cyan" },
    { label: "Critical / high findings", value: vulnerabilities.data ? activeVulnerabilities.filter(item => ["critical", "high"].includes(item.severity.toLowerCase())).length : undefined, note: vulnerabilities.data ? "Unremediated vulnerabilities" : vulnerabilities.error || "Loading source", icon: ShieldAlert, tone: "red" },
    { label: "Active threat detections", value: threats.data ? activeThreats.length : undefined, note: threats.data ? "Open rule-engine detections" : threats.error || "Loading source", icon: Activity, tone: "amber" },
    { label: "Open incidents", value: incidents.data ? openIncidents.length : undefined, note: incidents.data ? "Unresolved response cases" : incidents.error || "Loading source", icon: Siren, tone: "violet" },
    { label: "NIST CSF 2.0", value: compliance.data ? compliance.data.score + "%" : undefined, note: compliance.data ? compliance.data.implemented + " implemented · " + compliance.data.total_controls + " controls" : compliance.error || "Loading source", icon: FileCheck2, tone: "green" },
  ];

  const priorities = [
    ...activeVulnerabilities.filter(item => ["critical", "high"].includes(item.severity.toLowerCase())).map(item => ({ id: item.id, title: item.title, type: "Vulnerability", severity: item.severity, asset: item.asset_name, reference: item.cve })),
    ...activeThreats.filter(item => ["critical", "high"].includes(item.severity.toLowerCase())).map(item => ({ id: item.id, title: item.title, type: "Detection", severity: item.severity, asset: item.asset_name, reference: item.id })),
    ...openIncidents.filter(item => ["critical", "high"].includes(item.severity.toLowerCase())).map(item => ({ id: item.id, title: item.title, type: "Incident", severity: item.severity, asset: item.asset_name, reference: item.id })),
  ].sort((a, b) => (a.severity.toLowerCase() === "critical" ? 0 : 1) - (b.severity.toLowerCase() === "critical" ? 0 : 1)).slice(0, 6);

  return (
    <section className="posture-view">
      <header className="posture-header">
        <div>
          <div className="posture-eyebrow"><span /> SECURITY OPERATIONS CENTER / POSTURE</div>
          <h1>Security <em>Posture</em></h1>
          <p>Prioritized visibility across the NEXUS cloud security workflows.</p>
        </div>
        <button className="subtle-button" onClick={() => setRefresh(value => value + 1)} disabled={loading}>
          <RefreshCw size={14} className={loading ? "spin" : ""} /> Refresh posture
        </button>
      </header>

      <div className="posture-provenance">
        <div className="posture-provenance-icon"><Database size={18} /></div>
        <div><strong>NEXUS application records · PostgreSQL-backed</strong><span>These metrics summarize records stored in NEXUS. Cloud assets, findings and detections are seeded/sample records unless an external provider or scanner is connected.</span></div>
        <div className="posture-source-state">{allLoaded ? <><CheckCircle2 size={14}/> API DATA CONNECTED</> : <><WifiOff size={14}/> {failures.length ? "PARTIAL DATA" : "LOADING DATA"}</>}</div>
      </div>

      {failures.length > 0 && <div className="posture-warning"><AlertTriangle size={16}/><span>Some sources are unavailable: {failures.join(", ")}. Their values are shown as unavailable, not zero.</span></div>}

      <div className="posture-metrics">
        {metrics.map(metric => {
          const Icon = metric.icon;
          const sourceUnavailable = metric.value === undefined;
          return <article className={"posture-metric " + metric.tone} key={metric.label}>
            <div className="posture-metric-top"><span>{metric.label}</span><Icon size={17}/></div>
            <strong>{sourceUnavailable ? "—" : metric.value}</strong>
            <small>{metric.note}</small>
          </article>;
        })}
      </div>

      <div className="posture-grid">
        <section className="posture-panel">
          <div className="posture-panel-heading"><div><h2>Exposure by severity</h2><p>Active vulnerabilities and detections returned by the API</p></div><ShieldAlert size={18}/></div>
          {vulnerabilities.data && threats.data ? <div className="posture-severity-bars">
            {severityCounts.map(item => <div className="posture-severity-row" key={item.level}>
              <span>{item.level}</span><div><i className={item.level.toLowerCase()} style={{ width: (item.count / maxSeverity * 100) + "%" }} /></div><b>{item.count}</b>
            </div>)}
          </div> : <div className="posture-empty">{vulnerabilities.error || threats.error || "Loading severity data..."}</div>}
          <div className="posture-panel-foot">Counts exclude remediated, resolved and false-positive records.</div>
        </section>

        <section className="posture-panel">
          <div className="posture-panel-heading"><div><h2>Operational priorities</h2><p>Critical and high-severity records requiring review</p></div><AlertTriangle size={18}/></div>
          {priorities.length ? <div className="posture-priority-list">{priorities.map(item => <article key={item.type + item.id}>
            <div><strong>{item.title}</strong><small>{item.type} · {item.asset || "Asset not specified"}</small></div>
            <span className={"posture-severity-pill " + item.severity.toLowerCase()}>{item.severity}</span>
          </article>)}</div> : <div className="posture-empty">{loading ? "Loading priority records..." : failures.length ? "Priority list is incomplete because one or more sources are unavailable." : "No active critical or high records in the connected NEXUS datasets."}</div>}
          <div className="posture-panel-foot">Priorities are derived from current NEXUS records, not live cloud telemetry.</div>
        </section>
      </div>

      <div className="posture-bottom-grid">
        <section className="posture-panel posture-exposure">
          <div className="posture-panel-heading"><div><h2>External exposure indicators</h2><p>Asset inventory classification</p></div><Cloud size={18}/></div>
          {assets.data ? <div className="posture-exposure-stats">
            <div><strong>{assets.data.filter(item => item.public_exposure).length}</strong><span>Publicly exposed assets</span></div>
            <div><strong>{assets.data.filter(item => item.criticality.toLowerCase() === "critical").length}</strong><span>Criticality-rated assets</span></div>
            <div><strong>{assets.data.filter(item => item.status.toLowerCase() === "active").length}</strong><span>Active resources</span></div>
          </div> : <div className="posture-empty">{assets.error || "Loading asset inventory..."}</div>}
          <div className="posture-panel-foot">Inventory metadata only; no live AWS configuration scan is implied.</div>
        </section>
        <section className="posture-panel posture-compliance">
          <div className="posture-panel-heading"><div><h2>Compliance progress</h2><p>NIST CSF 2.0 assessment register</p></div><FileCheck2 size={18}/></div>
          {compliance.data ? <>
            <div className="posture-compliance-score"><strong>{compliance.data.score}%</strong><span>assessment score</span></div>
            <div className="posture-progress"><i style={{ width: Math.max(0, Math.min(100, compliance.data.score)) + "%" }} /></div>
            <div className="posture-compliance-meta"><span>{compliance.data.implemented} implemented</span><span>{compliance.data.partial} partial</span><span>{compliance.data.gaps} gaps</span><span>{compliance.data.not_assessed} not assessed</span></div>
          </> : <div className="posture-empty">{compliance.error || "Loading compliance assessment..."}</div>}
          <div className="posture-panel-foot">Assessment status is user-maintained; this is not an independent certification.</div>
        </section>
      </div>
      <div className="posture-disclaimer"><WifiOff size={14}/> No direct AWS account telemetry or external vulnerability scanner is connected in this view. Connectors are required before calling this live cloud monitoring.</div>
    </section>
  );
}
