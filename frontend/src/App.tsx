import { useEffect, useState } from "react";
import { apiFetch } from "./api";
import UserManagement from "./UserManagement";
import OperationalMetrics from "./OperationalMetrics";
import SecurityPostureOverview from "./SecurityPostureOverview";
import {
  Activity, AlertOctagon, ArrowUpRight, Bell, Boxes, CheckCircle2,
  ChevronDown, Cloud, Command, FileCheck2, Gauge, LayoutDashboard,
  LockKeyhole, Radar, Search, Server, Shield, ShieldAlert, ShieldCheck,
  Siren, Wifi, Zap, RefreshCw, Database, Globe2, AlertTriangle, Menu, X, History, Users
} from "lucide-react";

type CloudAsset = {
  id: string; name: string; resource_type: string; provider: string; region: string;
  environment: string; status: string; criticality: string; public_exposure: boolean;
};

type Vulnerability = { id: string; cve: string; title: string; severity: string; cvss: number; asset_id: string; asset_name: string; package: string; current_version: string; fixed_version: string; status: string; discovered_at: string; description: string; };

type ThreatDetection = { id: string; rule_id: string; title: string; description: string; severity: string; asset_id: string; asset_name: string; event_type: string; source: string; status: string; detected_at: string; evidence: string; };

type Incident = { id: string; title: string; description: string; severity: string; asset_id: string; asset_name: string; assigned_to: string; status: string; response_notes: string; created_at: string; updated_at: string; };

type ComplianceControl = { control_id: string; function: string; category: string; title: string; description: string; status: string; owner: string; evidence: string; last_assessed: string; };
type ComplianceOverview = { framework: string; score: number; total_controls: number; implemented: number; partial: number; gaps: number; not_assessed: number; controls: ComplianceControl[]; };
type AuditEvent = { id: string; module: string; entity_type: string; entity_id: string; action: string; summary: string; actor: string; changes: Record<string, unknown>; occurred_at: string; };
type AuditIntegrity = { status: "verified" | "partial" | "compromised" | "empty" | "unavailable"; total_events: number; verified_events: number; unsigned_events: number; invalid_events: number; unverifiable_events: number; chain_status: "verified" | "compromised" | "not_started"; chain_checked_events: number; chain_invalid_events: number; chain_head_hash: string | null; checked_at: string; };

type Overview = {
  assets_monitored: number;
  critical_findings: number;
  open_incidents: number;
  compliance_score: number;
  threat_level: string;
};

type CorrelatedRisk = {
  asset_id: string;
  asset_name: string;
  resource_type: string;
  environment: string;
  criticality: string;
  public_exposure: boolean;
  risk_score: number;
  risk_level: string;
  vulnerability_count: number;
  threat_count: number;
  factors: { factor: string; points: number; description: string }[];
  recommended_actions: string[];
};



type RiskCase = {
  id: string;
  asset_id: string;
  asset_name: string;
  title: string;
  risk_score: number;
  risk_level: string;
  status: "Open" | "In Progress" | "Mitigated" | "Accepted" | "Closed";
  owner: string;
  treatment_plan: string;
  analyst_notes: string;
  activity: { event: string; details: string; timestamp: string }[];
  updated_at: string;
};

type RiskEngineResponse = {
  status: string;
  engine: string;
  generated_at: string;
  total_assets_analyzed: number;
  total_active_vulnerabilities: number;
  total_active_threats: number;
  risks: CorrelatedRisk[];
  notice: string;
};

const nav = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "Asset inventory", icon: Boxes },
  { label: "Vulnerability management", icon: ShieldAlert },
  { label: "Threat detection", icon: Radar },
  { label: "Incident response", icon: Siren },
  { label: "Compliance center", icon: FileCheck2 },
  { label: "Executive risk dashboard", icon: Gauge },
  { label: "Audit trail", icon: History },
  { label: "Operations metrics", icon: Activity },
  { label: "User management", icon: Users },
];

function App({ currentUserRole }: { currentUserRole: string }) {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewRefresh, setOverviewRefresh] = useState(0);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [compliance, setCompliance] = useState<ComplianceOverview | null>(null);
  const [complianceLoading, setComplianceLoading] = useState(false);
  const [complianceError, setComplianceError] = useState("");
  const [complianceSearch, setComplianceSearch] = useState("");
  const [complianceRefresh, setComplianceRefresh] = useState(0);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState("");
  const [auditRefresh, setAuditRefresh] = useState(0);
  const [auditSearch, setAuditSearch] = useState("");
  const [auditModuleFilter, setAuditModuleFilter] = useState("all");
  const [auditIntegrity, setAuditIntegrity] = useState<AuditIntegrity | null>(null);
  const [auditIntegrityError, setAuditIntegrityError] = useState("");
  const [auditIntegrityLoading, setAuditIntegrityLoading] = useState(false);
  const [auditCheckpointLoading, setAuditCheckpointLoading] = useState(false);
  const [auditCheckpointMessage, setAuditCheckpointMessage] = useState("");
  const [auditCheckpointError, setAuditCheckpointError] = useState("");
  const [riskLoading, setRiskLoading] = useState(false);
  const [riskError, setRiskError] = useState("");
  const [riskRefresh, setRiskRefresh] = useState(0);
  const [correlatedRisks, setCorrelatedRisks] = useState<RiskEngineResponse | null>(null);
  const [riskCases, setRiskCases] = useState<RiskCase[]>([]);
  const [riskCaseUpdateError, setRiskCaseUpdateError] = useState("");
  const [riskCaseTransition, setRiskCaseTransition] = useState<{ id: string; status: RiskCase["status"]; reason: string } | null>(null);
  const [riskCaseSearch, setRiskCaseSearch] = useState("");
  const [riskAssetSearch, setRiskAssetSearch] = useState("");
  const [riskCaseCreateError, setRiskCaseCreateError] = useState("");
  const [creatingRiskCaseFor, setCreatingRiskCaseFor] = useState("");
  const [riskCaseDraft, setRiskCaseDraft] = useState<CorrelatedRisk | null>(null);
  const [riskCaseOwner, setRiskCaseOwner] = useState("Security Team");
  const [riskCasePlan, setRiskCasePlan] = useState("");
  const [riskCaseNotes, setRiskCaseNotes] = useState("");
  const [incidentLoading, setIncidentLoading] = useState(false);
  const [incidentError, setIncidentError] = useState("");
  const [incidentSearch, setIncidentSearch] = useState("");
  const [incidentRefresh, setIncidentRefresh] = useState(0);
  const [incidentTitle, setIncidentTitle] = useState("");
  const [incidentDescription, setIncidentDescription] = useState("");
  const [incidentSeverity, setIncidentSeverity] = useState("High");
  const [incidentAssetId, setIncidentAssetId] = useState("NX-ASSET-001");
  const [incidentAssetName, setIncidentAssetName] = useState("prod-customer-data");
  const [incidentAssignee, setIncidentAssignee] = useState("Security Analyst");
  const [incidentSaving, setIncidentSaving] = useState(false);

  const [active, setActive] = useState("Overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [apiState, setApiState] = useState("Connecting");
  const [assets, setAssets] = useState<CloudAsset[]>([]);
  const [threats, setThreats] = useState<ThreatDetection[]>([]);
  const [threatLoading, setThreatLoading] = useState(false);
  const [threatError, setThreatError] = useState("");
  const [threatSearch, setThreatSearch] = useState("");
  const [threatRefresh, setThreatRefresh] = useState(0);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [vulnLoading, setVulnLoading] = useState(false);
  const [vulnError, setVulnError] = useState("");
  const [vulnSearch, setVulnSearch] = useState("");
  const [vulnRefresh, setVulnRefresh] = useState(0);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [assetsError, setAssetsError] = useState("");
  const [assetSearch, setAssetSearch] = useState("");
  const [assetRefresh, setAssetRefresh] = useState(0);

  useEffect(() => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setOverviewLoading(true);
    Promise.all([
      apiFetch(`${apiBaseUrl}/api/v1/overview`).then((r) => {
        if (!r.ok) throw new Error("Overview API unavailable");
        return r.json() as Promise<Overview>;
      }),
      apiFetch(`${apiBaseUrl}/api/v1/vulnerabilities`).then((r) => {
        if (!r.ok) throw new Error("Vulnerability API unavailable");
        return r.json() as Promise<Vulnerability[]>;
      }),
    ])
      .then(([overviewData, vulnerabilityData]) => {
        if (cancelled) return;
        setOverview(overviewData);
        if (Array.isArray(vulnerabilityData)) setVulnerabilities(vulnerabilityData);
        setApiState("Connected");
      })
      .catch(() => {
        if (!cancelled) setApiState("API unavailable");
      })
      .finally(() => {
        if (!cancelled) setOverviewLoading(false);
      });
    return () => { cancelled = true; };
  }, [overviewRefresh]);

  useEffect(() => {
    if (active !== "Asset inventory") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setAssetsLoading(true);
    setAssetsError("");
    apiFetch(`${apiBaseUrl}/api/v1/assets`)
      .then((response) => { if (!response.ok) throw new Error(`Inventory request failed (${response.status})`); return response.json(); })
      .then((data: CloudAsset[]) => { if (!Array.isArray(data)) throw new Error("Unexpected inventory response"); if (!cancelled) setAssets(data); })
      .catch((error: Error) => { if (!cancelled) setAssetsError(error.message || "Unable to load cloud assets"); })
      .finally(() => { if (!cancelled) setAssetsLoading(false); });
    return () => { cancelled = true; };
  }, [active, assetRefresh]);

  useEffect(() => {
    if (active !== "Vulnerability management") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setVulnLoading(true);
    setVulnError("");
    apiFetch(`${apiBaseUrl}/api/v1/vulnerabilities`)
      .then((response) => { if (!response.ok) throw new Error(`Vulnerability request failed (${response.status})`); return response.json(); })
      .then((data: Vulnerability[]) => { if (!Array.isArray(data)) throw new Error("Unexpected vulnerability response"); if (!cancelled) setVulnerabilities(data); })
      .catch((error: Error) => { if (!cancelled) setVulnError(error.message || "Unable to load vulnerabilities"); })
      .finally(() => { if (!cancelled) setVulnLoading(false); });
    return () => { cancelled = true; };
  }, [active, vulnRefresh]);

  useEffect(() => {
    if (active !== "Threat detection") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setThreatLoading(true);
    setThreatError("");
    apiFetch(`${apiBaseUrl}/api/v1/threats`)
      .then((response) => { if (!response.ok) throw new Error(`Threat request failed (${response.status})`); return response.json(); })
      .then((data: ThreatDetection[]) => { if (!Array.isArray(data)) throw new Error("Unexpected threat response"); if (!cancelled) setThreats(data); })
      .catch((error: Error) => { if (!cancelled) setThreatError(error.message || "Unable to load detections"); })
      .finally(() => { if (!cancelled) setThreatLoading(false); });
    return () => { cancelled = true; };
  }, [active, threatRefresh]);


  useEffect(() => {
    if (active !== "Incident response") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setIncidentLoading(true);
    setIncidentError("");
    apiFetch(`${apiBaseUrl}/api/v1/incidents`)
      .then((response) => { if (!response.ok) throw new Error(`Incident request failed (${response.status})`); return response.json(); })
      .then((data: Incident[]) => { if (!Array.isArray(data)) throw new Error("Unexpected incident response"); if (!cancelled) setIncidents(data); })
      .catch((error: Error) => { if (!cancelled) setIncidentError(error.message || "Unable to load incidents"); })
      .finally(() => { if (!cancelled) setIncidentLoading(false); });
    return () => { cancelled = true; };
  }, [active, incidentRefresh]);

  useEffect(() => {
    if (active !== "Compliance center") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setComplianceLoading(true);
    setComplianceError("");
    apiFetch(`${apiBaseUrl}/api/v1/compliance`)
      .then((response) => { if (!response.ok) throw new Error(`Compliance request failed (${response.status})`); return response.json(); })
      .then((data: ComplianceOverview) => { if (!Array.isArray(data.controls)) throw new Error("Unexpected compliance response"); if (!cancelled) setCompliance(data); })
      .catch((error: Error) => { if (!cancelled) setComplianceError(error.message || "Unable to load compliance assessment"); })
      .finally(() => { if (!cancelled) setComplianceLoading(false); });
    return () => { cancelled = true; };
  }, [active, complianceRefresh]);

  useEffect(() => {
    if (active !== "Audit trail") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setAuditLoading(true);
    setAuditError("");
    apiFetch(`${apiBaseUrl}/api/v1/audit-events?limit=250`)
      .then(response => { if (!response.ok) throw new Error(`Audit event request failed (${response.status})`); return response.json(); })
      .then((data: AuditEvent[]) => {
        if (!Array.isArray(data)) throw new Error("Unexpected audit event response");
        if (!cancelled) setAuditEvents(data);
      })
      .catch((error: Error) => { if (!cancelled) setAuditError(error.message || "Unable to load audit events"); })
      .finally(() => { if (!cancelled) setAuditLoading(false); });
    return () => { cancelled = true; };
  }, [active, auditRefresh]);

  useEffect(() => {
    if (active !== "Audit trail" || currentUserRole !== "admin") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setAuditIntegrityLoading(true);
    setAuditIntegrityError("");
    apiFetch(`${apiBaseUrl}/api/v1/audit-events/integrity`)
      .then(async response => {
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || `Integrity verification failed (${response.status})`);
        return payload as AuditIntegrity;
      })
      .then(data => { if (!cancelled) setAuditIntegrity(data); })
      .catch((error: Error) => { if (!cancelled) setAuditIntegrityError(error.message || "Unable to verify audit integrity"); })
      .finally(() => { if (!cancelled) setAuditIntegrityLoading(false); });
    return () => { cancelled = true; };
  }, [active, auditRefresh, currentUserRole]);


  const exportAuditCheckpoint = async () => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    setAuditCheckpointLoading(true);
    setAuditCheckpointMessage("");
    setAuditCheckpointError("");
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/audit-events/integrity/checkpoint`);
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Checkpoint export failed (${response.status})`);
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `nexus-audit-checkpoint-${payload.chain_sequence || "latest"}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      setAuditCheckpointMessage("Checkpoint exported. Store the JSON file outside NEXUS and outside its database.");
    } catch (error) {
      setAuditCheckpointError(error instanceof Error ? error.message : "Unable to export audit checkpoint");
    } finally {
      setAuditCheckpointLoading(false);
    }
  };

  const verifyAuditCheckpointFile = async (file: File | undefined) => {
    if (!file) return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    setAuditCheckpointLoading(true);
    setAuditCheckpointMessage("");
    setAuditCheckpointError("");
    try {
      const checkpoint = JSON.parse(await file.text());
      const response = await apiFetch(`${apiBaseUrl}/api/v1/audit-events/integrity/checkpoint/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ checkpoint })
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Checkpoint verification failed (${response.status})`);
      const status = String(payload.status || "unknown").replaceAll("_", " ");
      setAuditCheckpointMessage(`Checkpoint verification: ${status}. ${payload.reason || ""}`.trim());
    } catch (error) {
      setAuditCheckpointError(error instanceof Error ? error.message : "Unable to verify audit checkpoint file");
    } finally {
      setAuditCheckpointLoading(false);
    }
  };

  useEffect(() => {
    if (active !== "Executive risk dashboard") return;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    let cancelled = false;
    setRiskLoading(true);
    setRiskError("");
    Promise.allSettled([
      apiFetch(apiBaseUrl + "/api/v1/assets").then(r => { if (!r.ok) throw new Error("Asset inventory unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/vulnerabilities").then(r => { if (!r.ok) throw new Error("Vulnerability data unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/threats").then(r => { if (!r.ok) throw new Error("Threat detection data unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/incidents").then(r => { if (!r.ok) throw new Error("Incident response data unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/compliance").then(r => { if (!r.ok) throw new Error("Compliance assessment unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/risks").then(r => { if (!r.ok) throw new Error("Risk correlation engine unavailable"); return r.json(); }),
      apiFetch(apiBaseUrl + "/api/v1/risk-cases").then(r => { if (!r.ok) throw new Error("Risk case management unavailable"); return r.json(); })
    ]).then(([assetResult, vulnerabilityResult, threatResult, incidentResult, complianceResult, riskEngineResult, riskCasesResult]) => {
      if (cancelled) return;
      const failures: string[] = [];
      if (assetResult.status === "fulfilled" && Array.isArray(assetResult.value)) setAssets(assetResult.value);
      else failures.push("Cloud assets");
      if (vulnerabilityResult.status === "fulfilled" && Array.isArray(vulnerabilityResult.value)) setVulnerabilities(vulnerabilityResult.value);
      else failures.push("Vulnerabilities");
      if (threatResult.status === "fulfilled" && Array.isArray(threatResult.value)) setThreats(threatResult.value);
      else failures.push("Threat detections");
      if (incidentResult.status === "fulfilled" && Array.isArray(incidentResult.value)) setIncidents(incidentResult.value);
      else failures.push("Incidents");
      if (complianceResult.status === "fulfilled" && Array.isArray(complianceResult.value?.controls)) setCompliance(complianceResult.value);
      else failures.push("Compliance");
      if (riskEngineResult.status === "fulfilled" && Array.isArray(riskEngineResult.value?.risks)) setCorrelatedRisks(riskEngineResult.value as RiskEngineResponse);
      else failures.push("Risk correlation engine");
      if (riskCasesResult.status === "fulfilled" && Array.isArray(riskCasesResult.value)) setRiskCases(riskCasesResult.value as RiskCase[]);
      else failures.push("Risk cases");
      setRiskError(failures.length ? "Some data sources could not be refreshed: " + failures.join(", ") + ". Previously loaded values are preserved." : "");
    }).finally(() => { if (!cancelled) setRiskLoading(false); });
    return () => { cancelled = true; };
  }, [active, riskRefresh]);

  const updateComplianceControl = async (controlId: string, updates: Partial<ComplianceControl>) => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/compliance/${encodeURIComponent(controlId)}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(updates)
      });
      if (!response.ok) throw new Error(`Control update failed (${response.status})`);
      const updated: ComplianceOverview = await response.json();
      setCompliance(updated);
    } catch (error) {
      setComplianceError(error instanceof Error ? error.message : "Unable to update compliance control");
    }
  };

  const openRiskCaseForm = (risk: CorrelatedRisk) => {
    setRiskCaseCreateError("");
    setRiskCaseOwner("Security Team");
    setRiskCaseNotes("");
    setRiskCasePlan([
      "Risk treatment actions:",
      ...risk.recommended_actions.map(action => "- " + action),
      "Validation: verify remediation effectiveness and document the resulting risk reduction."
    ].join("\n"));
    setRiskCaseDraft(risk);
  };

  const createRiskCase = async () => {
    if (!riskCaseDraft || !riskCaseOwner.trim() || !riskCasePlan.trim()) return;
    const risk = riskCaseDraft;
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    setRiskCaseCreateError("");
    setCreatingRiskCaseFor(risk.asset_id);
    try {
      const response = await apiFetch(apiBaseUrl + "/api/v1/risk-cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          asset_id: risk.asset_id,
          owner: riskCaseOwner.trim(),
          treatment_plan: riskCasePlan.trim(),
          analyst_notes: riskCaseNotes.trim()
        })
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || "Risk case creation failed (" + response.status + ")");
      const created: RiskCase = payload;
      setRiskCases(current => [created, ...current]);
      setRiskCaseDraft(null);
      setRiskCaseNotes("");
    } catch (error) {
      setRiskCaseCreateError(error instanceof Error ? error.message : "Unable to create risk treatment case");
    } finally {
      setCreatingRiskCaseFor("");
    }
  };
  const updateRiskCase = async (id: string, updates: Partial<Pick<RiskCase, "status" | "owner" | "treatment_plan" | "analyst_notes">> & { reason?: string }) => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    setRiskCaseUpdateError("");
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/risk-cases/${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updates)
      });
      if (!response.ok) { const payload = await response.json().catch(() => ({})); throw new Error(payload.detail || `Risk case update failed (${response.status})`); }
      const updated: RiskCase = await response.json();
      setRiskCases(current => current.map(item => item.id === id ? updated : item));
    } catch (error) {
      setRiskCaseUpdateError(error instanceof Error ? error.message : "Unable to update risk case");
    }
  };

  const updateVulnerabilityStatus = async (id: string, status: Vulnerability["status"]) => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/vulnerabilities/${encodeURIComponent(id)}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status })
      });
      if (!response.ok) throw new Error(`Vulnerability update failed (${response.status})`);
      const updated: Vulnerability = await response.json();
      setVulnerabilities(current => current.map(item => item.id === id ? updated : item));
      setRiskRefresh(value => value + 1);
    } catch (error) {
      setVulnError(error instanceof Error ? error.message : "Unable to update vulnerability status");
    }
  };

  const updateThreatStatus = async (id: string, status: ThreatDetection["status"]) => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/threats/${encodeURIComponent(id)}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status })
      });
      if (!response.ok) throw new Error(`Threat status update failed (${response.status})`);
      const updated: ThreatDetection = await response.json();
      setThreats(current => current.map(item => item.id === id ? updated : item));
      setRiskRefresh(value => value + 1);
    } catch (error) {
      setThreatError(error instanceof Error ? error.message : "Unable to update threat status");
    }
  };

  const updateIncident = async (id: string, updates: Partial<Incident>) => {
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/incidents/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(updates) });
      if (!response.ok) throw new Error(`Update failed (${response.status})`);
      const updated: Incident = await response.json();
      setIncidents(current => current.map(item => item.id === id ? updated : item));
    } catch (error) {
      setIncidentError(error instanceof Error ? error.message : "Unable to update incident");
    }
  };

  const createIncident = async () => {
    if (incidentTitle.trim().length < 5 || incidentDescription.trim().length < 10) {
      setIncidentError("Enter a title (at least 5 characters) and description (at least 10 characters).");
      return;
    }
    const apiBaseUrl = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";
    setIncidentSaving(true);
    setIncidentError("");
    try {
      const response = await apiFetch(`${apiBaseUrl}/api/v1/incidents`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: incidentTitle, description: incidentDescription, severity: incidentSeverity, asset_id: incidentAssetId, asset_name: incidentAssetName, assigned_to: incidentAssignee })
      });
      if (!response.ok) throw new Error(`Create incident failed (${response.status})`);
      const created: Incident = await response.json();
      setIncidents(current => [created, ...current]);
      setIncidentTitle("");
      setIncidentDescription("");
    } catch (error) {
      setIncidentError(error instanceof Error ? error.message : "Unable to create incident");
    } finally {
      setIncidentSaving(false);
    }
  };

  const filteredComplianceControls = (compliance?.controls ?? []).filter((control) =>
    [control.control_id, control.function, control.category, control.title, control.description, control.status, control.owner, control.evidence]
      .join(" ").toLowerCase().includes(complianceSearch.toLowerCase())
  );

  const filteredAuditEvents = auditEvents.filter(event =>
    (auditModuleFilter === "all" || event.module === auditModuleFilter) &&
    [event.id, event.module, event.entity_type, event.entity_id, event.action, event.summary, event.actor]
      .join(" ").toLowerCase().includes(auditSearch.trim().toLowerCase())
  );

  const filteredIncidents = incidents.filter((incident) =>
    [incident.id, incident.title, incident.description, incident.severity, incident.asset_name, incident.assigned_to, incident.status]
      .join(" ").toLowerCase().includes(incidentSearch.toLowerCase())
  );

  const filteredThreats = threats.filter((t) =>
    [t.id, t.rule_id, t.title, t.severity, t.asset_name, t.status, t.evidence].join(" ").toLowerCase().includes(threatSearch.toLowerCase())
  );

  const filteredVulnerabilities = vulnerabilities.filter((v) =>
    [v.id, v.cve, v.title, v.severity, v.asset_id, v.asset_name, v.package, v.current_version, v.fixed_version, v.status, v.description]
      .join(" ").toLowerCase().includes(vulnSearch.trim().toLowerCase())
  );

  const filteredRiskCases = riskCases.filter((item) =>
    [item.id, item.asset_id, item.asset_name, item.title, item.owner, item.status, item.risk_level, item.treatment_plan, item.analyst_notes]
      .join(" ").toLowerCase().includes(riskCaseSearch.trim().toLowerCase())
  );

  const filteredCorrelatedRisks = (correlatedRisks?.risks ?? []).filter((item) =>
    [item.asset_id, item.asset_name, item.resource_type, item.environment, item.criticality, item.risk_level]
      .join(" ").toLowerCase().includes(riskAssetSearch.trim().toLowerCase())
  );

  const filteredAssets = assets.filter((asset) =>
    [asset.id, asset.name, asset.resource_type, asset.provider, asset.region, asset.environment, asset.status, asset.criticality]
      .join(" ").toLowerCase().includes(assetSearch.toLowerCase())
  );

  const metrics = [
    { label: "Cloud assets monitored", value: overview ? overview.assets_monitored.toLocaleString() : "—", change: overview ? "PostgreSQL · API" : "Waiting for API", icon: Cloud, tone: "cyan" },
    { label: "Critical vulnerabilities", value: overview ? overview.critical_findings.toString() : "—", change: overview ? "Active critical findings" : "Waiting for API", icon: ShieldAlert, tone: "red" },
    { label: "Open incidents", value: overview ? overview.open_incidents.toString() : "—", change: overview ? "Unresolved incidents" : "Waiting for API", icon: Siren, tone: "amber" },
    { label: "Compliance posture", value: overview ? `${overview.compliance_score}%` : "—", change: overview ? "NIST control assessment" : "Waiting for API", icon: ShieldCheck, tone: "green" },
  ];

  const priorityFindings = vulnerabilities
    .filter(item => ["critical", "high"].includes(item.severity.toLowerCase()) && !["remediated", "false positive"].includes(item.status.toLowerCase()))
    .sort((a, b) => (a.severity.toLowerCase() === "critical" ? 0 : 1) - (b.severity.toLowerCase() === "critical" ? 0 : 1))
    .slice(0, 5)
    .map(item => ({
      id: item.id,
      title: item.title,
      asset: item.asset_name,
      severity: item.severity,
      age: item.discovered_at ? new Date(item.discovered_at).toLocaleDateString() : "Date unavailable",
    }));

  return (
    <div className="app-shell">
      <aside className={`sidebar${mobileNavOpen ? " mobile-open" : ""}`}>
        <div className="brand"><div className="brand-mark"><Command size={21}/></div><div><strong>NEXUS</strong><span>CLOUDSECOPS</span></div></div>
        <div className="workspace-label">WORKSPACE <span>PRODUCTION</span></div>
        <nav>{nav.filter(item => !["User management", "Operations metrics"].includes(item.label) || currentUserRole === "admin").map(({ label, icon: Icon }) => <button key={label} className={active === label ? "nav-item active" : "nav-item"} onClick={() => { setActive(label); setMobileNavOpen(false); }}><Icon size={17}/><span>{label}</span>{label === "Incident response" && <i className="nav-count">3</i>}</button>)}</nav>
        <div className="sidebar-bottom">
          <div className="security-status"><span className="pulse-dot"/><div><b>All systems operational</b><small>Last sync: just now</small></div></div>
          <div className="profile"><div className="avatar">SA</div><div><b>Security Analyst</b><small>Platform administrator</small></div><ChevronDown size={15}/></div>
        </div>
      </aside>
      {mobileNavOpen && <button className="mobile-nav-backdrop" aria-label="Close navigation menu" onClick={() => setMobileNavOpen(false)} />}

      <main className="main">
        <header className="topbar">
          <button className="mobile-menu-button" aria-label={mobileNavOpen ? "Close navigation menu" : "Open navigation menu"} aria-expanded={mobileNavOpen} onClick={() => setMobileNavOpen(open => !open)}>{mobileNavOpen ? <X size={20}/> : <Menu size={20}/>}</button>
          <div className="breadcrumbs"><span>Workspace</span><span className="slash">/</span><b>{active}</b></div>
          <div className="top-actions"><div className="environment"><span/> AWS / DEMO ENVIRONMENT</div><button className="icon-button"><Search size={17}/></button><button className="icon-button notification"><Bell size={17}/><i/></button><div className="top-avatar">SA</div></div>
        </header>

        <div className="content">
          {active === "Operations metrics" && currentUserRole === "admin" ? (
            <OperationalMetrics />
          ) : active === "User management" && currentUserRole === "admin" ? (
            <UserManagement />
          ) : active === "Overview" ? (
            <SecurityPostureOverview />
          ) : active === "Asset inventory" ? (
            <section className="inventory-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> CLOUD ASSET INVENTORY</div><h1>Cloud <em>Assets</em></h1><p>Discover and review the resources connected to your cloud environment.</p></div>
                <div className="date-chip"><Database size={15}/> INVENTORY SOURCE <span className="live-dot"/> DEMO DATA</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Assets in inventory</span><div className="metric-icon cyan"><Boxes size={17}/></div></div><div className="metric-value">{assets.length}</div><div className="metric-change"><span className="change-good">API-backed</span><span>records returned</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Publicly exposed</span><div className="metric-icon red"><Globe2 size={17}/></div></div><div className="metric-value">{assets.filter(a => a.public_exposure).length}</div><div className="metric-change"><span className="change-alert">Requires review</span><span>public exposure</span></div><div className="metric-accent red"/></article>
                <article className="metric-card"><div className="metric-top"><span>Critical assets</span><div className="metric-icon amber"><AlertTriangle size={17}/></div></div><div className="metric-value">{assets.filter(a => a.criticality.toLowerCase() === "critical").length}</div><div className="metric-change"><span className="change-alert">High impact</span><span>criticality rating</span></div><div className="metric-accent amber"/></article>
                <article className="metric-card"><div className="metric-top"><span>Active resources</span><div className="metric-icon green"><CheckCircle2 size={17}/></div></div><div className="metric-value">{assets.filter(a => a.status.toLowerCase() === "active").length}</div><div className="metric-change"><span className="change-good">Operational</span><span>resource status</span></div><div className="metric-accent green"/></article>
              </section>
              <section className="panel inventory-panel">
                <div className="panel-heading inventory-heading"><div><h3>Discovered cloud resources</h3><p>Asset records retrieved from the NEXUS API</p></div><button className="subtle-button" onClick={() => setAssetRefresh(v => v + 1)} disabled={assetsLoading}><RefreshCw size={14} className={assetsLoading ? "spin" : ""}/> Refresh inventory</button></div>
                <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search assets" placeholder="Search by name, type, region or ID..." value={assetSearch} onChange={e => setAssetSearch(e.target.value)}/></div><span className="inventory-count">{filteredAssets.length} OF {assets.length} ASSETS</span></div>
                {assetsLoading ? <div className="inventory-state"><span className="loader-dot"/> Loading cloud inventory from API...</div> :
                  assetsError ? <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Unable to load inventory</b><small>{assetsError}. Check the API deployment and try again.</small></div><button className="subtle-button" onClick={() => setAssetRefresh(v => v + 1)}>Retry</button></div> :
                  filteredAssets.length === 0 ? <div className="inventory-state">No assets match your search.</div> :
                  <div className="table-wrap"><table className="asset-table"><thead><tr><th>ASSET</th><th>RESOURCE TYPE</th><th>PROVIDER / REGION</th><th>ENVIRONMENT</th><th>STATUS</th><th>CRITICALITY</th><th>EXPOSURE</th></tr></thead><tbody>{filteredAssets.map(asset => <tr key={asset.id}><td><div className="asset-identity"><span className="asset-symbol"><Server size={15}/></span><div><b>{asset.name}</b><small>{asset.id}</small></div></div></td><td>{asset.resource_type}</td><td><div className="provider-cell">{asset.provider}<small>{asset.region}</small></div></td><td><span className="environment-tag">{asset.environment}</span></td><td><span className={`resource-status ${asset.status.toLowerCase()}`}><i/>{asset.status}</span></td><td><span className={`severity ${asset.criticality.toLowerCase()}`}><i/>{asset.criticality}</span></td><td>{asset.public_exposure ? <span className="exposure exposed"><AlertTriangle size={12}/> Public</span> : <span className="exposure private"><LockKeyhole size={12}/> Private</span>}</td></tr>)}</tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED</span><span>DEMO CLOUD DATA · NOT LIVE AWS DISCOVERY</span></div>
              </section>
            </section>
          ) : active === "Vulnerability management" ? (
            <section className="inventory-view vulnerability-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> VULNERABILITY MANAGEMENT</div><h1>Vulnerability <em>Center</em></h1><p>Prioritize software weaknesses and track remediation across your cloud assets.</p></div>
                <div className="date-chip"><ShieldAlert size={15}/> SCANNER SOURCE <span className="live-dot"/> DEMO FINDINGS</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Total findings</span><div className="metric-icon cyan"><ShieldAlert size={17}/></div></div><div className="metric-value">{vulnerabilities.length}</div><div className="metric-change"><span className="change-good">API-backed</span><span>records returned</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Critical</span><div className="metric-icon red"><AlertOctagon size={17}/></div></div><div className="metric-value">{vulnerabilities.filter(v => v.severity === "Critical").length}</div><div className="metric-change"><span className="change-alert">Immediate review</span><span>highest severity</span></div><div className="metric-accent red"/></article>
                <article className="metric-card"><div className="metric-top"><span>Open findings</span><div className="metric-icon amber"><AlertTriangle size={17}/></div></div><div className="metric-value">{vulnerabilities.filter(v => v.status === "Open").length}</div><div className="metric-change"><span className="change-alert">Needs action</span><span>not yet in progress</span></div><div className="metric-accent amber"/></article>
                <article className="metric-card"><div className="metric-top"><span>Remediated</span><div className="metric-icon green"><CheckCircle2 size={17}/></div></div><div className="metric-value">{vulnerabilities.filter(v => v.status === "Remediated").length}</div><div className="metric-change"><span className="change-good">Resolved</span><span>remediation complete</span></div><div className="metric-accent green"/></article>
              </section>
              <section className="panel inventory-panel">
                <div className="panel-heading inventory-heading"><div><h3>Vulnerability findings</h3><p>Findings retrieved from the NEXUS API</p></div><button className="subtle-button" onClick={() => setVulnRefresh(v => v + 1)} disabled={vulnLoading}><RefreshCw size={14} className={vulnLoading ? "spin" : ""}/> Refresh findings</button></div>
                <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search vulnerabilities" placeholder="Search by CVE, title, asset or package..." value={vulnSearch} onChange={e => setVulnSearch(e.target.value)}/></div><span className="inventory-count">{filteredVulnerabilities.length} OF {vulnerabilities.length} FINDINGS</span></div>
                {vulnLoading ? <div className="inventory-state"><span className="loader-dot"/> Loading vulnerability findings from API...</div> :
                  vulnError ? <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Unable to load findings</b><small>{vulnError}. Check the API deployment and try again.</small></div><button className="subtle-button" onClick={() => setVulnRefresh(v => v + 1)}>Retry</button></div> :
                  filteredVulnerabilities.length === 0 ? <div className="inventory-state">No findings match your search.</div> :
                  <div className="table-wrap"><table className="asset-table vuln-table"><thead><tr><th>VULNERABILITY</th><th>SEVERITY / CVSS</th><th>AFFECTED ASSET</th><th>PACKAGE</th><th>VERSION</th><th>REMEDIATION</th></tr></thead><tbody>{filteredVulnerabilities.map(v => <tr key={v.id}><td><div className="asset-identity"><span className="asset-symbol vuln-symbol"><ShieldAlert size={15}/></span><div><b>{v.title}</b><small>{v.cve} · {v.id}</small></div></div></td><td><span className={`severity ${v.severity.toLowerCase()}`}>{v.severity}</span><div className="cvss-score">{v.cvss.toFixed(1)} CVSS</div></td><td><div className="provider-cell">{v.asset_name}<small>{v.asset_id}</small></div></td><td>{v.package}</td><td><div className="provider-cell">{v.current_version}<small>Fixed: {v.fixed_version}</small></div></td><td><select className={`incident-select status-select ${v.status.toLowerCase().replace(" ", "-")}`} aria-label={`Update remediation status ${v.id}`} value={v.status} onChange={event => updateVulnerabilityStatus(v.id, event.target.value)}><option>Open</option><option>In progress</option><option>Remediated</option><option>False Positive</option></select></td></tr>)}</tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED</span><span>DEMO SECURITY FINDINGS · NO LIVE SCANNER CONNECTED</span></div>
              </section>
            </section>
          ) : active === "Incident response" ? (
            <section className="inventory-view incident-response-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> SECURITY OPERATIONS / CASE MANAGEMENT</div><h1>Incident <em>Response</em></h1><p>Investigate security events, assign responders, and track containment through resolution.</p></div>
                <div className="date-chip"><Siren size={15}/> RESPONSE WORKFLOW <span className="live-dot"/> DEMO CASES</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Total incidents</span><div className="metric-icon cyan"><Siren size={17}/></div></div><div className="metric-value">{incidents.length}</div><div className="metric-change"><span className="change-good">API-backed</span><span>case records</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Critical cases</span><div className="metric-icon red"><AlertOctagon size={17}/></div></div><div className="metric-value">{incidents.filter(i => i.severity === "Critical" && i.status !== "Resolved").length}</div><div className="metric-change"><span className="change-alert">Priority response</span><span>unresolved</span></div><div className="metric-accent red"/></article>
                <article className="metric-card"><div className="metric-top"><span>In progress</span><div className="metric-icon amber"><Activity size={17}/></div></div><div className="metric-value">{incidents.filter(i => i.status === "Investigating" || i.status === "Contained").length}</div><div className="metric-change"><span className="change-alert">Active response</span><span>investigating / contained</span></div><div className="metric-accent amber"/></article>
                <article className="metric-card"><div className="metric-top"><span>Resolved</span><div className="metric-icon green"><CheckCircle2 size={17}/></div></div><div className="metric-value">{incidents.filter(i => i.status === "Resolved").length}</div><div className="metric-change"><span className="change-good">Closed</span><span>response complete</span></div><div className="metric-accent green"/></article>
              </section>
              <section className="panel incident-create-panel">
                <div className="panel-heading"><div><h3>Create response case</h3><p>Open a case and assign an initial response owner</p></div><span className="panel-menu">NEW CASE</span></div>
                <div className="incident-form-grid">
                  <input aria-label="Incident title" placeholder="Incident title" value={incidentTitle} onChange={e => setIncidentTitle(e.target.value)}/>
                  <select aria-label="Incident severity" value={incidentSeverity} onChange={e => setIncidentSeverity(e.target.value)}><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
                  <input aria-label="Affected asset ID" value={incidentAssetId} onChange={e => setIncidentAssetId(e.target.value)} placeholder="Asset ID"/>
                  <input aria-label="Affected asset name" value={incidentAssetName} onChange={e => setIncidentAssetName(e.target.value)} placeholder="Asset name"/>
                  <input aria-label="Assigned responder" value={incidentAssignee} onChange={e => setIncidentAssignee(e.target.value)} placeholder="Assigned responder"/>
                  <textarea aria-label="Incident description" placeholder="Describe the event, impact, and initial context..." value={incidentDescription} onChange={e => setIncidentDescription(e.target.value)}/>
                </div>
                <div className="incident-form-actions"><span>New cases start with status OPEN</span><button className="primary-button" onClick={createIncident} disabled={incidentSaving}><Siren size={14}/>{incidentSaving ? "Creating case..." : "Create incident"}</button></div>
              </section>
              <section className="panel inventory-panel">
                <div className="panel-heading inventory-heading"><div><h3>Incident queue</h3><p>Cases retrieved from the NEXUS response API</p></div><button className="subtle-button" onClick={() => setIncidentRefresh(v => v + 1)} disabled={incidentLoading}><RefreshCw size={14} className={incidentLoading ? "spin" : ""}/> Refresh queue</button></div>
                <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search incidents" placeholder="Search by case, title, asset, owner or status..." value={incidentSearch} onChange={e => setIncidentSearch(e.target.value)}/></div><span className="inventory-count">{filteredIncidents.length} OF {incidents.length} INCIDENTS</span></div>
                {incidentError && <div className="incident-error"><AlertTriangle size={14}/>{incidentError}</div>}
                {incidentLoading ? <div className="inventory-state"><span className="loader-dot"/> Loading incident queue from API...</div> :
                  filteredIncidents.length === 0 ? <div className="inventory-state">No incidents match your search.</div> :
                  <div className="table-wrap"><table className="asset-table incident-table"><thead><tr><th>INCIDENT</th><th>SEVERITY</th><th>AFFECTED ASSET</th><th>RESPONDER</th><th>STATUS / ACTION</th></tr></thead><tbody>{filteredIncidents.map(incident => <tr key={incident.id}><td><div className="asset-identity"><span className="asset-symbol incident-symbol"><Siren size={15}/></span><div><b>{incident.title}</b><small>{incident.id} · {new Date(incident.created_at).toLocaleString()}</small><small className="incident-description">{incident.description}</small></div></div></td><td><span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span></td><td><div className="provider-cell">{incident.asset_name}<small>{incident.asset_id}</small></div></td><td><select className="incident-select" aria-label={`Assign ${incident.id}`} value={incident.assigned_to} onChange={e => updateIncident(incident.id, { assigned_to: e.target.value })}><option>Security Analyst</option><option>Cloud Security</option><option>Identity Team</option><option>Platform Team</option><option>Unassigned</option></select></td><td><select className={`incident-select status-select ${incident.status.toLowerCase()}`} aria-label={`Update status ${incident.id}`} value={incident.status} onChange={e => updateIncident(incident.id, { status: e.target.value })}><option>Open</option><option>Investigating</option><option>Contained</option><option>Resolved</option></select></td></tr>)}</tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED · CASE MANAGEMENT ACTIVE</span><span>DEMO INCIDENT DATA · PERSISTED IN POSTGRESQL</span></div>
              </section>
            </section>
          ) : active === "Compliance center" ? (
            <section className="inventory-view compliance-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> GOVERNANCE / RISK / COMPLIANCE</div><h1>Compliance <em>Center</em></h1><p>Assess security controls, track implementation gaps, and maintain evidence against NIST CSF 2.0.</p></div>
                <div className="date-chip"><FileCheck2 size={15}/> FRAMEWORK <span className="live-dot"/> NIST CSF 2.0</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Compliance score</span><div className="metric-icon cyan"><Gauge size={17}/></div></div><div className="metric-value">{compliance ? `${compliance.score}%` : "—"}</div><div className="metric-change"><span className="change-good">Weighted assessment</span><span>implemented + partial</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Implemented</span><div className="metric-icon green"><CheckCircle2 size={17}/></div></div><div className="metric-value">{compliance?.implemented ?? "—"}</div><div className="metric-change"><span className="change-good">Marked implemented</span><span>controls</span></div><div className="metric-accent green"/></article>
                <article className="metric-card"><div className="metric-top"><span>Implementation gaps</span><div className="metric-icon red"><AlertTriangle size={17}/></div></div><div className="metric-value">{compliance?.gaps ?? "—"}</div><div className="metric-change"><span className="change-alert">Requires action</span><span>identified gaps</span></div><div className="metric-accent red"/></article>
                <article className="metric-card"><div className="metric-top"><span>Partial / not assessed</span><div className="metric-icon amber"><Activity size={17}/></div></div><div className="metric-value">{compliance ? compliance.partial + compliance.not_assessed : "—"}</div><div className="metric-change"><span className="change-alert">Needs evidence</span><span>controls</span></div><div className="metric-accent amber"/></article>
              </section>
              <section className="panel compliance-framework-panel">
                <div className="panel-heading"><div><h3>NIST CSF 2.0 function coverage</h3><p>Control assessment grouped across the six framework functions</p></div><span className="panel-menu">{compliance?.total_controls ?? 0} CONTROLS</span></div>
                <div className="compliance-functions">
                  {["GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"].map((fn) => {
                    const controls = compliance?.controls.filter(control => control.function === fn) ?? [];
                    const completed = controls.filter(control => control.status === "Implemented").length;
                    const partial = controls.filter(control => control.status === "Partially implemented").length;
                    const score = controls.length ? Math.round(((completed + partial * 0.5) / controls.length) * 100) : 0;
                    return <article className="compliance-function" key={fn}><div><b>{fn}</b><strong>{score}%</strong></div><div className="compliance-progress"><i style={{ width: `${score}%` }}/></div><small>{completed} implemented · {partial} partial · {controls.length} controls</small></article>;
                  })}
                </div>
              </section>
              <section className="panel inventory-panel compliance-controls-panel">
                <div className="panel-heading inventory-heading"><div><h3>Control assessment register</h3><p>Update control status and document supporting evidence</p></div><button className="subtle-button" onClick={() => setComplianceRefresh(v => v + 1)} disabled={complianceLoading}><RefreshCw size={14} className={complianceLoading ? "spin" : ""}/> Refresh assessment</button></div>
                <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search compliance controls" placeholder="Search control, function, owner or evidence..." value={complianceSearch} onChange={e => setComplianceSearch(e.target.value)}/></div><span className="inventory-count">{filteredComplianceControls.length} OF {compliance?.total_controls ?? 0} CONTROLS</span></div>
                {complianceError && <div className="incident-error"><AlertTriangle size={14}/>{complianceError}</div>}
                {complianceLoading ? <div className="inventory-state"><span className="loader-dot"/> Loading NIST CSF assessment from API...</div> :
                  !compliance ? <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Unable to load assessment</b><small>{complianceError || "The compliance API did not return assessment data."}</small></div><button className="subtle-button" onClick={() => setComplianceRefresh(v => v + 1)}>Retry</button></div> :
                  filteredComplianceControls.length === 0 ? <div className="inventory-state">No controls match your search.</div> :
                  <div className="table-wrap"><table className="asset-table compliance-table"><thead><tr><th>CONTROL / CATEGORY</th><th>FUNCTION</th><th>STATUS / UPDATE</th><th>OWNER</th><th>EVIDENCE</th></tr></thead><tbody>{filteredComplianceControls.map(control => <tr key={control.control_id}><td><div className="asset-identity"><span className="asset-symbol compliance-symbol"><FileCheck2 size={15}/></span><div><b>{control.title}</b><small>{control.control_id} · {control.category}</small><small className="compliance-description">{control.description}</small></div></div></td><td><span className="environment-tag">{control.function}</span></td><td><select className={`incident-select compliance-status ${control.status.toLowerCase().replace(/ /g, "-")}`} aria-label={`Update status ${control.control_id}`} value={control.status} onChange={e => updateComplianceControl(control.control_id, { status: e.target.value })}><option>Implemented</option><option>Partially implemented</option><option>Gap</option><option>Not assessed</option></select></td><td><select className="incident-select" aria-label={`Assign owner ${control.control_id}`} value={control.owner} onChange={e => updateComplianceControl(control.control_id, { owner: e.target.value })}><option>Security Governance</option><option>Cloud Security</option><option>Vulnerability Team</option><option>Identity Team</option><option>Platform Team</option><option>Security Operations</option><option>Incident Response</option><option>Business Continuity</option></select></td><td><textarea className="compliance-evidence-input" aria-label={`Evidence ${control.control_id}`} defaultValue={control.evidence} onBlur={e => { if (e.target.value !== control.evidence) updateComplianceControl(control.control_id, { evidence: e.target.value }); }}/></td></tr>)}</tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED · ASSESSMENT ACTIVE</span><span>DEMO CONTROL EVIDENCE · NOT AN INDEPENDENT AUDIT OR CERTIFICATION</span></div>
              </section>
            </section>
          ) : active === "Threat detection" ? (
            <section className="inventory-view threat-detection-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> SECURITY MONITORING / RULE ENGINE</div><h1>Threat <em>Detection</em></h1><p>Identify suspicious cloud activity using deterministic security detection rules.</p></div>
                <div className="date-chip"><Radar size={15}/> TELEMETRY SOURCE <span className="live-dot"/> SAMPLE EVENTS</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Detections generated</span><div className="metric-icon cyan"><Radar size={17}/></div></div><div className="metric-value">{threats.length}</div><div className="metric-change"><span className="change-good">Rule engine</span><span>evaluated events</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Critical alerts</span><div className="metric-icon red"><AlertOctagon size={17}/></div></div><div className="metric-value">{threats.filter(t => t.severity === "Critical").length}</div><div className="metric-change"><span className="change-alert">Priority response</span><span>critical severity</span></div><div className="metric-accent red"/></article>
                <article className="metric-card"><div className="metric-top"><span>High severity</span><div className="metric-icon amber"><AlertTriangle size={17}/></div></div><div className="metric-value">{threats.filter(t => t.severity === "High").length}</div><div className="metric-change"><span className="change-alert">Analyst review</span><span>high severity</span></div><div className="metric-accent amber"/></article>
                <article className="metric-card"><div className="metric-top"><span>Detection rules</span><div className="metric-icon green"><ShieldCheck size={17}/></div></div><div className="metric-value">{new Set(threats.map(t => t.rule_id)).size}</div><div className="metric-change"><span className="change-good">Active logic</span><span>unique rule IDs</span></div><div className="metric-accent green"/></article>
              </section>
              <section className="panel inventory-panel">
                <div className="panel-heading inventory-heading"><div><h3>Detection queue</h3><p>Alerts generated by the NEXUS sample telemetry rule engine</p></div><button className="subtle-button" onClick={() => setThreatRefresh(v => v + 1)} disabled={threatLoading}><RefreshCw size={14} className={threatLoading ? "spin" : ""}/> Re-evaluate events</button></div>
                <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search detections" placeholder="Search by rule, alert, asset or evidence..." value={threatSearch} onChange={e => setThreatSearch(e.target.value)}/></div><span className="inventory-count">{filteredThreats.length} OF {threats.length} DETECTIONS</span></div>
                {threatLoading ? <div className="inventory-state"><span className="loader-dot"/> Evaluating sample telemetry against detection rules...</div> :
                  threatError ? <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Unable to load detections</b><small>{threatError}. Check the API deployment and try again.</small></div><button className="subtle-button" onClick={() => setThreatRefresh(v => v + 1)}>Retry</button></div> :
                  filteredThreats.length === 0 ? <div className="inventory-state">No detections match your search.</div> :
                  <div className="table-wrap"><table className="asset-table threat-table"><thead><tr><th>DETECTION</th><th>SEVERITY</th><th>AFFECTED ASSET</th><th>RULE / EVENT</th><th>EVIDENCE</th><th>STATUS</th></tr></thead><tbody>{filteredThreats.map(t => <tr key={t.id}><td><div className="asset-identity"><span className="asset-symbol threat-symbol"><Radar size={15}/></span><div><b>{t.title}</b><small>{t.id} · {new Date(t.detected_at).toLocaleString()}</small></div></div></td><td><span className={`severity ${t.severity.toLowerCase()}`}>{t.severity}</span></td><td><div className="provider-cell">{t.asset_name}<small>{t.asset_id}</small></div></td><td><div className="provider-cell">{t.rule_id}<small>{t.event_type}</small></div></td><td className="evidence-cell">{t.evidence}</td><td><select className={`incident-select status-select ${t.status.toLowerCase().replace(" ", "-")}`} aria-label={`Update detection status ${t.id}`} value={t.status} onChange={event => updateThreatStatus(t.id, event.target.value)}><option>New</option><option>Investigating</option><option>Resolved</option><option>False Positive</option></select></td></tr>)}</tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED · RULE ENGINE ACTIVE</span><span>DEMO TELEMETRY · NOT LIVE AWS MONITORING</span></div>
              </section>
            </section>
          ) : active === "Executive risk dashboard" ? (
            <section className="inventory-view executive-risk-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> EXECUTIVE SECURITY INTELLIGENCE</div><h1>Executive <em>Risk Dashboard</em></h1><p>Consolidated risk posture across cloud assets, vulnerabilities, detections, incidents, and NIST CSF 2.0.</p></div>
                <div className="date-chip"><Gauge size={15}/> RISK INTELLIGENCE <span className="live-dot"/> API AGGREGATED</div>
              </section>
              {riskLoading ? <div className="inventory-state"><span className="loader-dot"/> Aggregating security posture from NEXUS services...</div> : (
                <>
                  {riskError && <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Partial data refresh</b><small>{riskError}</small></div><button className="subtle-button" onClick={() => setRiskRefresh(v => v + 1)}>Retry</button></div>}
                  <section className="inventory-summary">
                    <article className="metric-card"><div className="metric-top"><span>Cloud assets</span><div className="metric-icon cyan"><Cloud size={17}/></div></div><div className="metric-value">{assets.length}</div><div className="metric-change"><span className="change-good">{assets.filter(a => a.status.toLowerCase() === "active").length} active</span><span>inventory records</span></div><div className="metric-accent cyan"/></article>
                    <article className="metric-card"><div className="metric-top"><span>Critical / high vulnerabilities</span><div className="metric-icon red"><ShieldAlert size={17}/></div></div><div className="metric-value">{vulnerabilities.filter(v => ["critical","high"].includes(v.severity.toLowerCase()) && v.status.toLowerCase() !== "remediated").length}</div><div className="metric-change"><span className="change-alert">Prioritized findings</span><span>not remediated</span></div><div className="metric-accent red"/></article>
                    <article className="metric-card"><div className="metric-top"><span>Active threat detections</span><div className="metric-icon amber"><Radar size={17}/></div></div><div className="metric-value">{threats.filter(t => t.status.toLowerCase() !== "resolved").length}</div><div className="metric-change"><span className="change-alert">{threats.filter(t => t.severity.toLowerCase() === "critical").length} critical</span><span>demo detections</span></div><div className="metric-accent amber"/></article>
                    <article className="metric-card"><div className="metric-top"><span>NIST CSF 2.0 score</span><div className="metric-icon green"><ShieldCheck size={17}/></div></div><div className="metric-value">{compliance?.score ?? 0}%</div><div className="metric-change"><span className="change-good">{compliance?.implemented ?? 0} implemented</span><span>of {compliance?.total_controls ?? 0} controls</span></div><div className="metric-accent green"/></article>
                  </section>
                  <section className="middle-grid executive-risk-grid">
                    <article className="panel"><div className="panel-heading"><div><h3>Exposure by severity</h3><p>Open vulnerability findings and active detections</p></div><ShieldAlert size={17}/></div>
                      <div className="risk-bars">{(["Critical","High","Medium","Low"] as const).map(level => {
                        const vulnCount = vulnerabilities.filter(v => v.severity.toLowerCase() === level.toLowerCase() && v.status.toLowerCase() !== "remediated").length;
                        const threatCount = threats.filter(t => t.severity.toLowerCase() === level.toLowerCase() && t.status.toLowerCase() !== "resolved").length;
                        const total = vulnCount + threatCount;
                        const max = Math.max(1, ...["Critical","High","Medium","Low"].map(s => vulnerabilities.filter(v => v.severity.toLowerCase() === s.toLowerCase() && v.status.toLowerCase() !== "remediated").length + threats.filter(t => t.severity.toLowerCase() === s.toLowerCase() && t.status.toLowerCase() !== "resolved").length));
                        return <div className="risk-bar-row" key={level}><span>{level}</span><div className="risk-bar-track"><i className={"risk-bar-fill " + level.toLowerCase()} style={{width: (total / max * 100) + "%"}}/></div><b>{total}</b></div>;
                      })}</div>
                      <div className="risk-legend executive-legend"><span><i className="risk-dot critical"/> Vulnerabilities + detections</span><small>Counts exclude remediated / resolved records</small></div>
                    </article>
                    <article className="panel executive-incident-panel"><div className="panel-heading"><div><h3>Incident response posture</h3><p>Current case lifecycle</p></div><Siren size={17}/></div>
                      <div className="incident-posture-total"><strong>{incidents.filter(i => i.status.toLowerCase() !== "resolved").length}</strong><span>ACTIVE CASES</span></div>
                      <div className="incident-status-list">{(["Open","Investigating","Contained","Resolved"] as const).map(status => <div key={status}><span>{status}</span><b>{incidents.filter(i => i.status.toLowerCase() === status.toLowerCase()).length}</b></div>)}</div>
                      <button className="text-button" onClick={() => setActive("Incident response")}>Open incident queue <ArrowUpRight size={14}/></button>
                    </article>
                  </section>
                  <section className="panel inventory-panel correlated-risk-panel">
                    <div className="panel-heading inventory-heading">
                      <div><h3>Asset risk intelligence</h3><p>Correlated risk scores calculated by the NEXUS Risk Correlation Engine</p></div>
                      <span className="risk-engine-status"><i/> ENGINE ACTIVE</span>
                    </div>
                    {correlatedRisks ? (
                      <>
                        <div className="correlated-risk-summary">
                          <div><strong>{correlatedRisks.total_assets_analyzed}</strong><span>ASSETS ANALYZED</span></div>
                          <div><strong>{correlatedRisks.total_active_vulnerabilities}</strong><span>ACTIVE VULNERABILITIES</span></div>
                          <div><strong>{correlatedRisks.total_active_threats}</strong><span>ACTIVE THREATS</span></div>
                          <div><strong>{correlatedRisks.risks.filter(item => item.risk_level.toLowerCase() === "critical" || item.risk_level.toLowerCase() === "high").length}</strong><span>HIGH / CRITICAL RISKS</span></div>
                        </div>
                        <div className="inventory-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search correlated asset risks" placeholder="Search by asset name, asset ID, type or environment..." value={riskAssetSearch} onChange={event => setRiskAssetSearch(event.target.value)}/></div><span className="inventory-count">{filteredCorrelatedRisks.length} OF {correlatedRisks.risks.length} ASSETS</span></div>
                        {filteredCorrelatedRisks.length === 0 ? <div className="inventory-state">No assets match your search.</div> : <div className="correlated-risk-list">
                          {filteredCorrelatedRisks.map(item => (
                            <article className="correlated-risk-item" key={item.asset_id}>
                              <div className="correlated-risk-main">
                                <div className="correlated-risk-identity">
                                  <span className="asset-symbol"><ShieldAlert size={15}/></span>
                                  <div><b>{item.asset_name}</b><small>{item.asset_id} · {item.resource_type} · {item.environment}</small></div>
                                </div>
                                <div className="correlated-risk-score">
                                  <strong>{item.risk_score}<small>/100</small></strong>
                                  <span className={`severity ${item.risk_level.toLowerCase()}`}><i/>{item.risk_level}</span>
                                </div>
                              </div>
                              <div className="correlated-risk-meter"><i className={item.risk_level.toLowerCase()} style={{ width: Math.max(0, Math.min(100, item.risk_score)) + "%" }}/></div>
                              <div className="correlated-risk-meta">
                                <span>{item.criticality} criticality</span>
                                <span>{item.public_exposure ? "Publicly exposed" : "Not publicly exposed"}</span>
                                <span>{item.vulnerability_count} vulnerabilities</span>
                                <span>{item.threat_count} threats</span>
                              </div>                              <div className="risk-case-create-row">
                                {riskCases.some(riskCase => riskCase.asset_id === item.asset_id) ? (
                                  <button className="subtle-button" onClick={() => document.getElementById("risk-case-" + riskCases.find(riskCase => riskCase.asset_id === item.asset_id)?.id)?.scrollIntoView({ behavior: "smooth", block: "center" })}>
                                    <CheckCircle2 size={14}/> View existing case
                                  </button>
                                ) : (
                                  <button className="subtle-button" onClick={() => openRiskCaseForm(item)} disabled={creatingRiskCaseFor === item.asset_id}>
                                    Create treatment case
                                  </button>
                                )}
                              </div>
                            <details className="correlated-risk-details">
                                <summary>View risk factors and recommended actions</summary>
                                <div className="correlated-risk-detail-grid">
                                  <div><b>Contributing factors</b>{item.factors.map((factor, index) => <p key={factor.factor + index}><span>{factor.factor} <strong>+{factor.points}</strong></span><small>{factor.description}</small></p>)}</div>
                                  <div><b>Recommended actions</b><ul>{item.recommended_actions.map((action, index) => <li key={index}>{action}</li>)}</ul></div>
                                </div>
                              </details>
                            </article>
                          ))}
                        </div>}
                        <div className="correlated-risk-notice">{correlatedRisks.notice}</div>
                        <div className="inventory-footnote"><span><i className="live-dot"/> LIVE API · RISK CORRELATION ENGINE</span><span>CALCULATED {new Date(correlatedRisks.generated_at).toLocaleString()}</span></div>
                      </>
                    ) : (
                      <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Risk intelligence is not available</b><small>{riskError || "The risk engine has not returned data yet."}</small></div><button className="subtle-button" onClick={() => setRiskRefresh(v => v + 1)}>Retry</button></div>
                    )}
                  </section>
                  <section className="panel inventory-panel risk-case-management-panel">
                    <div className="panel-heading inventory-heading">
                      <div><h3>Risk case management</h3><p>Persistent treatment cases retrieved from the NEXUS API</p></div>
                      <span className="risk-engine-status"><i/> {riskCases.length} CASES</span>
                    </div>
                    <div className="inventory-toolbar risk-case-search-toolbar"><div className="inventory-search"><Search size={15}/><input aria-label="Search risk treatment cases" placeholder="Search by case ID, asset, owner, status or treatment plan..." value={riskCaseSearch} onChange={event => setRiskCaseSearch(event.target.value)}/></div><span className="inventory-count">{filteredRiskCases.length} OF {riskCases.length} CASES</span></div>
                    {riskCaseUpdateError && <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Case update failed</b><small>{riskCaseUpdateError}</small></div></div>}
                    {riskCaseCreateError && <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Case creation failed</b><small>{riskCaseCreateError}</small></div></div>}
                    {riskCases.length === 0 ? (
                      <div className="inventory-state">No risk treatment cases have been created yet.</div>
                    ) : filteredRiskCases.length === 0 ? (
                      <div className="inventory-state">No risk cases match your search.</div>
                    ) : (
                      <div className="correlated-risk-list">
                        {filteredRiskCases.map(item => (
                          <article className="correlated-risk-item" id={"risk-case-" + item.id} key={item.id}>
                            <div className="correlated-risk-main">
                              <div className="correlated-risk-identity">
                                <span className="asset-symbol"><FileCheck2 size={15}/></span>
                                <div><b>{item.title}</b><small>{item.id} · {item.asset_id} · {item.asset_name}</small></div>
                              </div>
                              <div className="correlated-risk-score">
                                <strong>{item.risk_score}<small>/100</small></strong>
                                <span className={`severity ${item.risk_level.toLowerCase()}`}><i/>{item.risk_level}</span>
                              </div>
                            </div>
                            <div className="correlated-risk-meta">
                              <span>Owner: {item.owner}</span>
                              <span>Updated: {new Date(item.updated_at).toLocaleString()}</span>
                              <span>{item.activity.length} activity events</span>
                            </div>
                            <div className="risk-case-controls">
                              <div className="risk-case-control">
                                <label htmlFor={`risk-status-${item.id}`}>CASE STATUS</label>
                                <select
                                  id={`risk-status-${item.id}`}
                                  value={item.status}
                                  onChange={event => {
                                    const status = event.target.value as RiskCase["status"];
                                    if (["Mitigated", "Accepted", "Closed"].includes(status)) {
                                      setRiskCaseUpdateError("");
                                      setRiskCaseTransition({ id: item.id, status, reason: "" });
                                      return;
                                    }
                                    setRiskCaseTransition(null);
                                    void updateRiskCase(item.id, { status });
                                  }}
                                >
                                  <option>Open</option>
                                  <option>In Progress</option>
                                  <option>Mitigated</option>
                                  <option>Accepted</option>
                                  <option>Closed</option>
                                </select>
                              </div>
                              <div className="risk-case-control">
                                <label htmlFor={`risk-owner-${item.id}`}>CASE OWNER</label>
                                <input
                                  id={`risk-owner-${item.id}`}
                                  type="text"
                                  defaultValue={item.owner}
                                  aria-label="Case owner"
                                  onBlur={event => {
                                    const owner = event.currentTarget.value.trim();
                                    if (owner && owner !== item.owner) void updateRiskCase(item.id, { owner });
                                  }}
                                  onKeyDown={event => {
                                    if (event.key === "Enter") event.currentTarget.blur();
                                  }}
                                />
                              </div>
                            </div>
                              {riskCaseTransition && riskCaseTransition.id === item.id && (
                                <section className="risk-evidence-workspace" aria-label="Risk status evidence">
                                  <div className="risk-evidence-heading">
                                    <div className="risk-evidence-icon"><ShieldCheck size={17} /></div>
                                    <div className="risk-evidence-heading-copy">
                                      <span className="risk-evidence-kicker">NEXUS <i /> RISK GOVERNANCE</span>
                                      <h4>{riskCaseTransition.status === "Mitigated" ? "Mitigation evidence" : riskCaseTransition.status === "Accepted" ? "Risk acceptance record" : "Case closure record"}</h4>
                                      <p>{riskCaseTransition.status === "Mitigated"
                                        ? "Record the verification evidence before this risk can be marked as mitigated."
                                        : riskCaseTransition.status === "Accepted"
                                          ? "Record the authorization and rationale for accepting this risk."
                                          : "Provide the closure rationale for this treatment case."}</p>
                                    </div>
                                    <span className="risk-evidence-required">REQUIRED</span>
                                  </div>
                                  {riskCaseTransition.status === "Closed" && !["Mitigated", "Accepted"].includes(item.status) ? (
                                    <div className="risk-evidence-warning"><AlertTriangle size={15} /><span><b>Closure unavailable</b>This case must first reach Mitigated or Accepted status.</span></div>
                                  ) : (
                                    <div className="risk-evidence-field">
                                      <label htmlFor={`risk-evidence-${item.id}`}>{riskCaseTransition.status === "Mitigated" ? "VERIFICATION EVIDENCE" : riskCaseTransition.status === "Accepted" ? "APPROVAL & ACCEPTANCE RATIONALE" : "CLOSURE JUSTIFICATION"}</label>
                                      <textarea
                                        id={`risk-evidence-${item.id}`}
                                        rows={3}
                                        value={riskCaseTransition.reason}
                                        onChange={event => setRiskCaseTransition(current => current ? { ...current, reason: event.target.value } : current)}
                                        placeholder={riskCaseTransition.status === "Mitigated" ? "Describe the control, patch, or validation performed and the evidence reviewed..." : riskCaseTransition.status === "Accepted" ? "Identify the approver, business rationale, and any conditions or review date..." : "Summarize the final review and reason for closing this case..."}
                                        aria-label={riskCaseTransition.status + " evidence"}
                                      />
                                      <div className="risk-evidence-field-meta"><span>Minimum 10 characters · Include specific, reviewable details</span><b className={riskCaseTransition.reason.trim().length >= 10 ? "is-valid" : ""}>{riskCaseTransition.reason.trim().length} / 10</b></div>
                                    </div>
                                  )}
                                  <div className="risk-evidence-footer">
                                    <span><LockKeyhole size={12} /> Recorded in case activity history</span>
                                    <div className="risk-evidence-actions">
                                      <button className="subtle-button" onClick={() => setRiskCaseTransition(null)}>Cancel</button>
                                      {!(riskCaseTransition.status === "Closed" && !["Mitigated", "Accepted"].includes(item.status)) && (
                                        <button className="primary-button risk-evidence-confirm" disabled={riskCaseTransition.reason.trim().length < 10} onClick={() => {
                                          const { status: nextStatus, reason } = riskCaseTransition;
                                          void updateRiskCase(item.id, { status: nextStatus, reason: reason.trim() });
                                          setRiskCaseTransition(null);
                                        }}>Save evidence & update status <ArrowUpRight size={13} /></button>
                                      )}
                                    </div>
                                  </div>
                                </section>
                              )}
                            <details className="correlated-risk-details">
                              <summary>View treatment plan and activity history</summary>
                              <div className="correlated-risk-detail-grid">
                                <div className="risk-case-editable-details"><b>Treatment plan</b><textarea
                                      key={item.id + "-plan-" + item.updated_at}
                                      defaultValue={item.treatment_plan}
                                      rows={4}
                                      aria-label="Risk treatment plan"
                                      placeholder="Describe the actions required to reduce this risk..."
                                      onBlur={event => {
                                        const treatment_plan = event.currentTarget.value.trim();
                                        if (treatment_plan !== item.treatment_plan) void updateRiskCase(item.id, { treatment_plan });
                                      }}
                                    /><b>Analyst notes</b><p>{item.analyst_notes || "No analyst notes recorded."}</p></div>
                                <div><b>Activity history</b><ul>{item.activity.map((event, index) => <li key={event.event + index}><strong>{event.event}</strong> — {event.details}<small>{new Date(event.timestamp).toLocaleString()}</small></li>)}</ul></div>
                              </div>
                            </details>
                          </article>
                        ))}
                      </div>
                    )}
                    <div className="inventory-footnote"><span><i className="live-dot"/> LIVE API · POSTGRESQL CASE RECORDS</span><span>STATUS CHANGES ARE AUDITED</span></div>
                  </section>
                  <section className="panel inventory-panel executive-priority-panel">
                    <div className="panel-heading inventory-heading"><div><h3>Priority risk register</h3><p>Highest-severity open vulnerabilities and unresolved incidents</p></div><button className="subtle-button" onClick={() => setRiskRefresh(v => v + 1)} disabled={riskLoading}><RefreshCw size={14} className={riskLoading ? "spin" : ""}/> Refresh risk data</button></div>
                    <div className="table-wrap"><table className="asset-table"><thead><tr><th>RISK ITEM</th><th>TYPE</th><th>SEVERITY</th><th>AFFECTED RESOURCE</th><th>STATUS</th></tr></thead><tbody>
                      {[...vulnerabilities.filter(v => ["critical","high"].includes(v.severity.toLowerCase()) && v.status.toLowerCase() !== "remediated").map(v => ({id:v.id,title:v.title,type:"Vulnerability",severity:v.severity,asset:v.asset_name,status:v.status})), ...incidents.filter(i => i.status.toLowerCase() !== "resolved" && ["critical","high"].includes(i.severity.toLowerCase())).map(i => ({id:i.id,title:i.title,type:"Incident",severity:i.severity,asset:i.asset_name,status:i.status}))].sort((a,b) => (a.severity === "Critical" ? 0 : 1) - (b.severity === "Critical" ? 0 : 1)).slice(0,8).map(item => <tr key={item.type + "-" + item.id}><td><div className="finding-title">{item.title}<small>{item.id}</small></div></td><td>{item.type}</td><td><span className={"severity " + item.severity.toLowerCase()}><i/>{item.severity}</span></td><td className="asset-name">{item.asset}</td><td><span className="remediation-status in-progress"><i/>{item.status}</span></td></tr>)}
                    </tbody></table></div>
                    <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED · EXECUTIVE VIEW AGGREGATED</span><span>DEMO SECURITY DATA · NOT LIVE AWS TELEMETRY</span></div>
                  </section>
                </>
              )}
            </section>
          ) : active === "Audit trail" ? (
            <section className="inventory-view audit-trail-view">
              <section className="welcome-row">
                <div><div className="eyebrow"><span className="eyebrow-line"/> SECURITY GOVERNANCE / ACTIVITY HISTORY</div><h1>Audit <em>Trail</em></h1><p>Review recorded changes across incidents, detections, risk cases, and compliance controls.</p></div>
                <div className="date-chip"><History size={15}/> AUDIT EVENTS <span className="live-dot"/> DATABASE-BACKED</div>
              </section>
              <section className="inventory-summary">
                <article className="metric-card"><div className="metric-top"><span>Recorded events</span><div className="metric-icon cyan"><Activity size={17}/></div></div><div className="metric-value">{auditEvents.length}</div><div className="metric-change"><span className="change-good">Persisted</span><span>audit records</span></div><div className="metric-accent cyan"/></article>
                <article className="metric-card"><div className="metric-top"><span>Tracked modules</span><div className="metric-icon green"><Database size={17}/></div></div><div className="metric-value">{new Set(auditEvents.map(event => event.module)).size}</div><div className="metric-change"><span className="change-good">Core workflows</span><span>with audit events</span></div><div className="metric-accent green"/></article>
                <article className="metric-card"><div className="metric-top"><span>Actor attribution</span><div className="metric-icon amber"><LockKeyhole size={17}/></div></div><div className="metric-value">Active</div><div className="metric-change"><span className="change-good">Authenticated</span><span>account identity</span></div><div className="metric-accent amber"/></article>
                <article className="metric-card"><div className="metric-top"><span>Visible records</span><div className="metric-icon cyan"><Search size={17}/></div></div><div className="metric-value">{filteredAuditEvents.length}</div><div className="metric-change"><span className="change-good">Filtered view</span><span>of loaded events</span></div><div className="metric-accent cyan"/></article>
              </section>
              {currentUserRole === "admin" && (
                <section className="panel inventory-panel audit-integrity-panel">
                  <div className="panel-heading inventory-heading">
                    <div><h3>Audit integrity verification</h3><p>Cryptographic verification of signed audit-event content</p></div>
                    <button className="subtle-button" onClick={() => setAuditRefresh(value => value + 1)} disabled={auditIntegrityLoading || auditCheckpointLoading}><RefreshCw size={14} className={auditIntegrityLoading ? "spin" : ""}/> Verify again</button>
                    <button className="subtle-button" onClick={exportAuditCheckpoint} disabled={auditCheckpointLoading || auditIntegrityLoading}>{auditCheckpointLoading ? "Working..." : "Export checkpoint"}</button>
                    <label className="subtle-button">Verify saved checkpoint
                      <input aria-label="Select saved audit checkpoint JSON" type="file" accept=".json,application/json" disabled={auditCheckpointLoading || auditIntegrityLoading} onChange={event => { void verifyAuditCheckpointFile(event.target.files?.[0]); event.currentTarget.value = ""; }} />
                    </label>
                  </div>
                  {auditCheckpointError && <div className="inventory-state error-state"><AlertTriangle size={16}/>{auditCheckpointError}</div>}
                  {auditCheckpointMessage && <div className="inventory-state">{auditCheckpointMessage}</div>}
                  {auditIntegrityLoading ? <div className="inventory-state">Verifying audit signatures...</div> :
                    auditIntegrityError ? <div className="inventory-state error-state"><AlertTriangle size={17}/>{auditIntegrityError}</div> :
                    auditIntegrity && <div className="audit-integrity-content">
                      <div className={`audit-integrity-status ${auditIntegrity.status}`}><span className="audit-integrity-indicator"/><strong>{auditIntegrity.status === "verified" ? "SIGNATURES VERIFIED" : auditIntegrity.status === "partial" ? "PARTIAL VERIFICATION" : auditIntegrity.status === "compromised" ? "INTEGRITY FAILURE DETECTED" : auditIntegrity.status === "unavailable" ? "VERIFICATION KEY UNAVAILABLE" : "NO AUDIT EVENTS"}</strong></div>
                      <div className={`audit-integrity-status ${auditIntegrity.chain_status === "compromised" ? "compromised" : auditIntegrity.chain_status === "verified" ? "verified" : "partial"}`}><span className="audit-integrity-indicator"/><strong>EVENT CHAIN: {auditIntegrity.chain_status === "verified" ? "LINKS VERIFIED" : auditIntegrity.chain_status === "compromised" ? "CHAIN ANOMALY DETECTED" : "NOT STARTED"}</strong></div>
                      <div className="audit-integrity-counts">
                        <span><b>{auditIntegrity.verified_events}</b> Verified signatures</span>
                        <span><b>{auditIntegrity.unsigned_events}</b> Legacy / unsigned</span>
                        <span><b>{auditIntegrity.invalid_events}</b> Invalid signatures</span>
                        <span><b>{auditIntegrity.unverifiable_events}</b> Unverifiable</span>
                        <span><b>{auditIntegrity.total_events}</b> Total checked</span>
                        <span><b>{auditIntegrity.chain_checked_events}</b> Chain-linked</span>
                        <span><b>{auditIntegrity.chain_invalid_events}</b> Chain anomalies</span>
                      </div>
                      <p>Last checked {new Date(auditIntegrity.checked_at).toLocaleString()}. HMAC-SHA256 verifies signed event content; the hash chain links newly signed events and can detect internal sequence gaps or reordering. A database-only chain cannot prove deletion of its newest tail without an independently stored checkpoint. Legacy events remain unchanged. A missing signing key is reported as unavailable, not as tampering.</p>
                    </div>}
                </section>
              )}
              <section className="panel inventory-panel">
                <div className="panel-heading inventory-heading"><div><h3>Security activity ledger</h3><p>Newest events first · latest 250 records</p></div><button className="subtle-button" onClick={() => setAuditRefresh(value => value + 1)} disabled={auditLoading}><RefreshCw size={14} className={auditLoading ? "spin" : ""}/> Refresh audit trail</button></div>
                <div className="inventory-toolbar">
                  <div className="inventory-search"><Search size={15}/><input aria-label="Search audit events" placeholder="Search by event, record, module or action..." value={auditSearch} onChange={event => setAuditSearch(event.target.value)}/></div>
                  <select className="incident-select status-select" aria-label="Filter audit events by module" value={auditModuleFilter} onChange={event => setAuditModuleFilter(event.target.value)}>
                    <option value="all">All modules</option><option value="incidents">Incident response</option><option value="threats">Threat detection</option><option value="risk_cases">Risk management</option><option value="compliance">Compliance</option>
                  </select>
                  <span className="inventory-count">{filteredAuditEvents.length} OF {auditEvents.length} EVENTS</span>
                </div>
                {auditLoading ? <div className="inventory-state"><span className="loader-dot"/> Loading audit history from API...</div> :
                  auditError ? <div className="inventory-state error-state"><AlertTriangle size={18}/><div><b>Unable to load audit history</b><small>{auditError}</small></div><button className="subtle-button" onClick={() => setAuditRefresh(value => value + 1)}>Retry</button></div> :
                  filteredAuditEvents.length === 0 ? <div className="inventory-state">No audit events match the selected filters.</div> :
                  <div className="table-wrap"><table className="asset-table audit-table"><thead><tr><th>DATE / TIME</th><th>MODULE</th><th>ACTION</th><th>RECORD</th><th>ACTOR</th><th>SUMMARY</th><th>CHANGES</th></tr></thead><tbody>
                    {filteredAuditEvents.map(event => <tr key={event.id}>
                      <td className="muted-cell">{new Date(event.occurred_at).toLocaleString()}</td>
                      <td><span className="environment-tag">{event.module.replace("_", " ")}</span></td>
                      <td><div className="finding-title">{event.action}</div></td>
                      <td><div className="provider-cell">{event.entity_id}<small>{event.entity_type}</small></div></td>
                      <td>{event.actor}</td>
                      <td>{event.summary}</td>
                      <td><details><summary>View</summary><pre>{JSON.stringify(event.changes, null, 2)}</pre></details></td>
                    </tr>)}
                  </tbody></table></div>}
                <div className="inventory-footnote"><span><i className="live-dot"/> API CONNECTED · POSTGRESQL AUDIT EVENTS</span><span>FREE-FORM EVIDENCE AND NOTES ARE NOT COPIED INTO EVENT PAYLOADS</span></div>
              </section>
              <div className="inventory-state">Events are attributed to the authenticated account that performed each supported change.</div>
            </section>
          ) : (
          <>
          <section className="welcome-row">
            <div><div className="eyebrow"><span className="eyebrow-line"/> SECURITY OPERATIONS CENTER</div><h1>Command <em>Center</em></h1><p>Real-time visibility across your cloud security posture.</p></div>
            <div className="date-chip"><Activity size={15}/> LIVE SECURITY OVERVIEW <span className="live-dot"/></div>
          </section>

          <section className="hero-panel">
            <div className="hero-grid"/>
            <div className="hero-copy"><div className="hero-kicker"><Zap size={13}/> NEXUS THREAT INTELLIGENCE</div><h2>Your cloud.<br/><span>Under control.</span></h2><p>Unified security insights, prioritized risks, and incident intelligence — all in one operational view.</p><button className="primary-button" onClick={() => setActive("Threat detection")}>Explore threat activity <ArrowUpRight size={16}/></button></div>
            <div className="hero-orbit"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="orbit-core"><Shield size={38}/><span>NX</span></div><div className="orbit-tag tag-top"><i/> THREAT MONITORING</div><div className="orbit-tag tag-bottom"><CheckCircle2 size={13}/> DEFENSE ACTIVE</div></div>
            <div className="hero-foot"><span><span className="live-dot"/> MONITORING ACTIVE</span><span>TELEMETRY PIPELINE <b>DEMO</b></span><span>REGION <b>US-WEST-2</b></span></div>
          </section>

          <section className="section-heading"><div><h3>Security posture</h3><p>Key indicators calculated from persisted security records</p></div><button className="subtle-button" onClick={() => setOverviewRefresh(value => value + 1)} disabled={overviewLoading}><RefreshCw size={14} className={overviewLoading ? "spin" : ""}/> {overviewLoading ? "Refreshing..." : "Refresh metrics"}</button></section>
          <section className="metric-grid">{metrics.map(({ label, value, change, icon: Icon, tone }) => <article className="metric-card" key={label}><div className="metric-top"><span>{label}</span><div className={`metric-icon ${tone}`}><Icon size={17}/></div></div><div className="metric-value">{value}</div><div className="metric-change"><span className={tone === "red" ? "change-alert" : "change-good"}>{change}</span><span>vs. previous period</span></div><div className={`metric-accent ${tone}`}/></article>)}</section>

          <section className="middle-grid">
            <article className="panel threat-panel"><div className="panel-heading"><div><h3>Threat activity</h3><p>Detection events over the last 24 hours</p></div><span className="panel-menu">•••</span></div><div className="threat-summary"><div><small>EVENTS DETECTED</small><strong>2,491</strong><span className="positive">↓ 12.8% from yesterday</span></div><div className="threat-legend"><span><i className="legend-critical"/>Critical</span><span><i className="legend-high"/>High</span><span><i className="legend-medium"/>Medium</span></div></div><div className="chart"><div className="chart-y"><span>600</span><span>400</span><span>200</span><span>0</span></div><div className="chart-main"><div className="chart-gridlines"><i/><i/><i/><i/></div><svg viewBox="0 0 620 150" preserveAspectRatio="none" role="img" aria-label="Illustrative threat activity trend"><defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#16c8e8" stopOpacity=".25"/><stop offset="100%" stopColor="#16c8e8" stopOpacity="0"/></linearGradient></defs><path d="M0 112 C28 105 35 85 65 92 S100 118 130 90 S165 80 190 86 S225 40 255 62 S290 85 320 70 S355 93 385 57 S420 69 450 42 S490 65 520 30 S570 50 620 18 L620 150 L0 150Z" fill="url(#area)"/><path d="M0 112 C28 105 35 85 65 92 S100 118 130 90 S165 80 190 86 S225 40 255 62 S290 85 320 70 S355 93 385 57 S420 69 450 42 S490 65 520 30 S570 50 620 18" fill="none" stroke="#21c7e8" strokeWidth="2.5" vectorEffect="non-scaling-stroke"/></svg><div className="chart-x"><span>00:00</span><span>04:00</span><span>08:00</span><span>12:00</span><span>16:00</span><span>20:00</span><span>24:00</span></div></div></div></article>
            <article className="panel risk-panel"><div className="panel-heading"><div><h3>Risk distribution</h3><p>Findings by severity</p></div><span className="panel-menu">•••</span></div><div className="donut-wrap"><div className="donut"><div className="donut-center"><strong>128</strong><small>TOTAL FINDINGS</small></div></div></div><div className="risk-legend"><div><span><i className="risk-dot critical"/>Critical</span><b>07 <small>5.5%</small></b></div><div><span><i className="risk-dot high"/>High</span><b>24 <small>18.8%</small></b></div><div><span><i className="risk-dot medium"/>Medium</span><b>56 <small>43.8%</small></b></div><div><span><i className="risk-dot low"/>Low</span><b>41 <small>32.0%</small></b></div></div></article>
          </section>

          <section className="panel findings-panel"><div className="panel-heading"><div><h3>Priority findings</h3><p>Active critical and high vulnerabilities from the API</p></div><button className="text-button" onClick={() => setActive("Vulnerability management")}>View all findings <ArrowUpRight size={14}/></button></div><div className="table-wrap"><table><thead><tr><th>FINDING</th><th>AFFECTED ASSET</th><th>SEVERITY</th><th>DETECTED</th><th/></tr></thead><tbody>{priorityFindings.length ? priorityFindings.map((f) => <tr key={f.id}><td><div className="finding-title">{f.title}<small>{f.id}</small></div></td><td className="asset-name"><Server size={14}/>{f.asset}</td><td><span className={`severity ${f.severity.toLowerCase()}`}><i/>{f.severity}</span></td><td className="muted-cell">{f.age}</td><td><button className="row-action" aria-label={`Open finding ${f.id}`} onClick={() => setActive("Vulnerability management")}><ArrowUpRight size={15}/></button></td></tr>) : <tr><td colSpan={5} className="muted-cell">{apiState === "Connected" ? "No active critical or high vulnerabilities." : "Connect to the API to load priority findings."}</td></tr>}</tbody></table></div></section>
          </>
          )}
          {riskCaseDraft && (
            <div className="risk-case-modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) setRiskCaseDraft(null); }}>
              <section className="risk-case-modal" role="dialog" aria-modal="true" aria-labelledby="risk-case-modal-title">
                <div className="risk-case-modal-heading">
                  <div><span className="eyebrow">RISK TREATMENT WORKFLOW</span><h2 id="risk-case-modal-title">Create treatment case</h2><p>Review the asset context and complete the case details before saving.</p></div>
                  <button className="risk-case-modal-close" type="button" aria-label="Close form" onClick={() => setRiskCaseDraft(null)}>×</button>
                </div>
                <div className="risk-case-context">
                  <div><small>ASSET</small><strong>{riskCaseDraft.asset_name}</strong><span>{riskCaseDraft.asset_id}</span></div>
                  <div><small>CURRENT RISK</small><strong>{riskCaseDraft.risk_score}/100 · {riskCaseDraft.risk_level}</strong><span>{riskCaseDraft.criticality} criticality · {riskCaseDraft.public_exposure ? "Publicly exposed" : "Not publicly exposed"}</span></div>
                  <div><small>RELATED FINDINGS</small><strong>{riskCaseDraft.vulnerability_count} vulnerabilities</strong><span>{riskCaseDraft.threat_count} active threats</span></div>
                </div>
                <div className="risk-case-form-fields">
                  <label>CASE OWNER<input value={riskCaseOwner} onChange={event => setRiskCaseOwner(event.target.value)} placeholder="Assign a person or team" required /></label>
                  <label>TREATMENT PLAN<textarea value={riskCasePlan} onChange={event => setRiskCasePlan(event.target.value)} rows={6} placeholder="Define the actions to reduce this risk..." required /></label>
                  <label>INITIAL ANALYST NOTES <span className="optional-label">OPTIONAL</span><textarea value={riskCaseNotes} onChange={event => setRiskCaseNotes(event.target.value)} rows={3} placeholder="Add context, investigation notes, or decisions..." /></label>
                </div>
                {riskCaseCreateError && <div className="risk-case-form-error"><AlertTriangle size={15}/>{riskCaseCreateError}</div>}
                <div className="risk-case-modal-actions">
                  <button className="text-button" type="button" onClick={() => setRiskCaseDraft(null)}>Cancel</button>
                  <button className="subtle-button primary-risk-action" type="button" onClick={() => void createRiskCase()} disabled={!riskCaseOwner.trim() || !riskCasePlan.trim() || creatingRiskCaseFor === riskCaseDraft.asset_id}>
                    {creatingRiskCaseFor === riskCaseDraft.asset_id ? "Saving case..." : "Create case"}
                  </button>
                </div>
              </section>
            </div>
          )}
          <footer><span>© 2026 NEXUS SECURITY SYSTEMS <b>·</b> PLATFORM v0.1.0</span><span className="api-indicator"><i className={apiState === "Connected" ? "online" : ""}/>{apiState === "Connected" ? "API CONNECTED" : apiState.toUpperCase()}</span><span>BUILT FOR DEFENSE <LockKeyhole size={12}/></span></footer>
        </div>
      </main>
    </div>
  );
}

export default App;
