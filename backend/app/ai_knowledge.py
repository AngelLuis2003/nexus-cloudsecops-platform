"""Curated product manual for NEXUS AI Assistant.

This knowledge is derived from the application's current frontend and backend source.
It describes implemented behavior, not a promise of external integrations. Seed records
are illustrative samples. Never place credentials, customer secrets, or live records here.
"""

KNOWLEDGE = [
    {
        "id": "product-overview",
        "title": "NEXUS product overview and navigation",
        "keywords": ["nexus", "overview", "home", "dashboard", "navigation", "platform", "modules", "security posture", "soc", "cloudsecops"],
        "aliases": ["what is nexus", "how does the application work", "platform guide", "main dashboard"],
        "content": (
            "NEXUS CloudSecOps is a cloud security operations platform with an authenticated React/TypeScript "
            "frontend and FastAPI backend. Its navigation contains Overview, Asset Inventory, Vulnerability "
            "Management, Threat Detection, Incident Response, Compliance Center, Executive Risk Dashboard, "
            "Audit Trail, Operations Metrics, and User Management. The UI calls versioned /api/v1 endpoints. "
            "The backend persists application records in PostgreSQL in production (SQLite is used as a local/test "
            "fallback). The product currently includes clearly illustrative seeded records; it is not yet a "
            "connected cloud discovery, vulnerability scanning, or live telemetry service. Explain this boundary "
            "whenever someone asks whether a resource or event was discovered in their real cloud account."
        ),
    },
    {
        "id": "overview",
        "title": "Overview and security posture",
        "keywords": ["overview", "dashboard", "posture", "metrics", "indicators", "score", "assets monitored", "critical findings", "open incidents", "threat level"],
        "aliases": ["home page", "security summary", "executive summary", "what does overview show"],
        "content": (
            "Overview is built from persisted NEXUS records, not hard-coded dashboard totals. Its API response "
            "contains assets_monitored, critical_findings, open_incidents, compliance_score, and threat_level. "
            "Critical findings counts active vulnerabilities whose severity is Critical; Remediated and False "
            "Positive findings are excluded. Open incidents counts incidents whose status is not Resolved. "
            "Compliance score gives full credit to Implemented controls and half credit to Partially implemented "
            "controls. Threat level is derived from the highest-severity active threat: Critical maps to critical, "
            "High to elevated, Medium to guarded, and Low to low. These are summaries of records currently stored "
            "in NEXUS, not proof of complete cloud-account coverage."
        ),
    },
    {
        "id": "assets",
        "title": "Asset Inventory",
        "keywords": ["asset", "assets", "inventory", "cloud", "resource", "s3", "bucket", "eks", "kubernetes", "rds", "database", "ec2", "instance", "security group", "region", "environment", "criticality", "public exposure"],
        "aliases": ["asset inventory", "cloud inventory", "public asset", "asset details", "list resources"],
        "content": (
            "Asset Inventory is served by GET /api/v1/assets and is read-only for Analyst and Viewer roles. "
            "Each record has id, name, resource_type, provider, region, environment, status, criticality, "
            "and public_exposure. The initial illustrative inventory contains five AWS-shaped sample records: "
            "an S3 bucket, EKS cluster, RDS database, EC2 instance, and security group. These records are seeded "
            "once when the database has no asset records and are not discovered from AWS. public_exposure is a "
            "stored risk indicator; users must validate actual cloud policies and network configuration before "
            "treating it as confirmed exposure. Asset records are linked to vulnerability findings, threat "
            "detections, and risk correlation by asset_id."
        ),
    },
    {
        "id": "vulnerabilities",
        "title": "Vulnerability Management",
        "keywords": ["vulnerability", "vulnerabilities", "finding", "findings", "cve", "cvss", "critical", "high", "medium", "low", "patch", "remediation", "package", "version", "false positive"],
        "aliases": ["vulnerability management", "how to fix a vulnerability", "patch management", "security findings"],
        "content": (
            "Vulnerability Management uses GET /api/v1/vulnerabilities to list findings and PATCH "
            "/api/v1/vulnerabilities/{finding_id} to update status. A finding includes id, CVE, title, severity, "
            "CVSS, asset_id/name, package, current_version, fixed_version, status, discovered_at, and description. "
            "Allowed statuses are Open, In progress, Remediated, and False Positive. Status changes are persisted, "
            "written to the Audit Trail, and added to related risk-case activity. The initial six findings are "
            "illustrative sample data; no live vulnerability scanner is connected. CVSS expresses standardized "
            "technical severity, not the probability of exploitation in this particular environment. Before "
            "marking a finding Remediated, confirm the fixed version is deployed and retest the affected asset. "
            "False Positive should be used only after documenting validation outside this assistant."
        ),
    },
    {
        "id": "threat-detection",
        "title": "Threat Detection and sample detection rules",
        "keywords": ["threat", "detection", "alert", "event", "evidence", "rule", "signal", "cloudtrail", "config", "authentication", "brute force", "ssh", "acl", "api anomaly"],
        "aliases": ["threat detection", "investigate an alert", "security alert", "suspicious activity"],
        "content": (
            "Threat Detection exposes GET /api/v1/threats to list persisted detections and PATCH /api/v1/threats/{detection_id}. Detection "
            "records include id, rule_id, title, description, severity, asset_id, asset_name, event_type, source, status, "
            "detected_at, and evidence. Allowed statuses are New, Investigating, Resolved, and False Positive. "
            "A changed status is persisted, written to Audit Trail, and appended to related risk-case activity. The documented API does not define severity or asset query filters, a separate detail endpoint, analyst notes on detections, or automatic incident creation/linking; do not tell users these capabilities exist. Current rules evaluate "
            "illustrative sample events: public storage ACL changes (Critical), SSH ingress rule additions (High), "
            "at least 20 failed authentication attempts (High), and API request volume at least five times its "
            "sample baseline (Medium). The source labels mention CloudTrail, Config, auth logs, and API telemetry "
            "samples; these are not live AWS feeds. A detection is a signal to validate, not proof of compromise. "
            "Recommend reviewing the recorded evidence, associated asset, expected change window, identity context when independently available, and related activity before escalation. Distinguish these analyst recommendations from NEXUS features."
        ),
    },
    {
        "id": "incident-response",
        "title": "Incident Response workflow",
        "keywords": ["incident", "response", "case", "containment", "investigation", "assigned", "assignee", "notes", "severity", "open", "investigating", "contained", "resolved"],
        "aliases": ["incident response", "create an incident", "update incident", "respond to alert", "incident lifecycle"],
        "content": (
            "Incident Response uses GET and POST /api/v1/incidents and PATCH /api/v1/incidents/{incident_id}. "
            "Create an incident with a title (5-140 characters), description (10-1000), severity (Critical, "
            "High, Medium, Low), asset_id, asset_name, and optional assignee. New incidents start Open with "
            "empty response notes and timestamps. Allowed lifecycle statuses are Open, Investigating, Contained, "
            "and Resolved. Updates can change status, assignee, and response_notes (up to 1000 characters). "
            "Creation and updates are recorded in Audit Trail. A safe analyst workflow is validate the detection, "
            "scope affected assets and identities, preserve evidence, coordinate containment under the approved "
            "incident plan, eradicate root cause, recover, and document lessons learned. Do not recommend "
            "destructive containment solely from an unverified sample alert."
        ),
    },
    {
        "id": "compliance",
        "title": "Compliance Center and NIST CSF 2.0",
        "keywords": ["compliance", "nist", "framework", "control", "evidence", "implemented", "partially implemented", "gap", "not assessed", "govern", "identify", "protect", "detect", "respond", "recover"],
        "aliases": ["compliance center", "compliance score", "nist controls", "control assessment", "evidence status"],
        "content": (
            "Compliance Center tracks an illustrative NIST Cybersecurity Framework 2.0 assessment. The current "
            "seed includes 12 controls across GOVERN, IDENTIFY, PROTECT, DETECT, RESPOND, and RECOVER. Each "
            "control has control_id, function, category, title, description, status, owner, evidence, and "
            "last_assessed. Status values are Implemented, Partially implemented, Gap, and Not assessed. "
            "The score formula is round(((Implemented + 0.5 * Partially implemented) / total controls) * 100); "
            "Gap and Not assessed receive no points. GET /api/v1/compliance reads the assessment. PATCH "
            "/api/v1/compliance/{control_id} updates status, owner, or evidence and refreshes last_assessed. "
            "Changes are audited. The Analyst and Viewer roles have read-only access; Admin can update. "
            "This sample assessment is not a certification, external audit opinion, or independently verified "
            "evidence of organizational compliance."
        ),
    },
    {
        "id": "risk-engine",
        "title": "Executive Risk Dashboard and risk calculation",
        "keywords": ["risk", "risk score", "risk level", "correlation", "criticality", "exposure", "factor", "points", "recommendation", "risk engine"],
        "aliases": ["executive risk dashboard", "why is risk high", "how is risk calculated", "risk score formula"],
        "content": (
            "The Executive Risk Dashboard calls GET /api/v1/risks. The NEXUS Risk Correlation Engine joins each "
            "asset to its vulnerability and threat records by asset_id, excludes inactive records with statuses "
            "closed, resolved, remediated, fixed, or false positive, and sorts assets by descending score. "
            "The score starts with asset criticality points: Critical 35, High 25, Medium 15, Low 5 (unknown "
            "defaults to 5). Public exposure adds 20. Each active vulnerability adds Critical 15, High 10, "
            "Medium 6, or Low 3, capped at 30 total vulnerability points. Active threat detections use the "
            "same severity points, capped at 30. Final score is capped at 100. Levels are Critical at 75+, "
            "High at 50-74, Medium at 25-49, and Low below 25. The API returns factors and recommended actions. "
            "This is NEXUS's deterministic prioritization model, not a calibrated probability of breach or "
            "industry-standard risk score. Explain the contributing factors rather than presenting the score "
            "as an absolute truth."
        ),
    },
    {
        "id": "risk-cases",
        "title": "Risk treatment cases and lifecycle",
        "keywords": ["risk case", "risk cases", "treatment", "mitigation", "accepted", "owner", "analyst notes", "activity", "closure", "justification"],
        "aliases": ["risk treatment", "create risk case", "close risk case", "accept risk", "mitigate risk"],
        "content": (
            "Risk Case Management uses GET and POST /api/v1/risk-cases and PATCH /api/v1/risk-cases/{case_id}. "
            "A case is created from the latest calculated snapshot for one asset; only one case per asset is "
            "allowed. It stores the asset, risk score and level, criticality, public exposure, vulnerability "
            "and threat counts, contributing factors, recommended actions, owner, treatment plan, analyst notes, "
            "status, and activity history. Status values are Open, In Progress, Mitigated, Accepted, and Closed. "
            "Moving to Mitigated, Accepted, or Closed requires a documented reason; mitigation evidence must "
            "contain at least 10 characters. A case can move to Closed only after it is Mitigated or Accepted. "
            "Updates append activity and audit records. Treat accepted risk as a documented decision, not as "
            "proof that the underlying exposure disappeared."
        ),
    },
    {
        "id": "audit-trail",
        "title": "Audit Trail, signatures, hash chain, and checkpoints",
        "keywords": ["audit", "trail", "event", "signature", "hash", "chain", "checkpoint", "integrity", "verified", "unsigned", "tamper", "rollback"],
        "aliases": ["audit trail", "audit log", "verify audit", "export checkpoint", "audit integrity"],
        "content": (
            "Audit Trail uses /api/v1/audit-events. Events record id, module, entity_type, entity_id, action, "
            "summary, actor, changes, and occurred_at. Events are appended when important records are changed. "
            "When AUDIT_SIGNING_KEY is configured with at least 32 characters, new events receive an HMAC-SHA256 "
            "signature and are linked into a SHA-256 hash chain with sequence and previous hash. Existing legacy "
            "unsigned events are preserved and are not automatically invalid. Integrity states distinguish "
            "verified, partial, compromised, empty, and unavailable. Admin-only endpoints expose detailed "
            "integrity, export a portable signed checkpoint, and verify a previously exported checkpoint. "
            "Non-admin users cannot view identity-module audit events; only Admin can access integrity details "
            "and checkpoint operations. Keep exported checkpoints securely outside the application/database: "
            "an independent checkpoint helps detect rollback of the chain tail. Never share signing keys or "
            "checkpoint secrets in chat."
        ),
    },
    {
        "id": "operations",
        "title": "Operations Metrics and API observability",
        "keywords": ["operations", "metrics", "observability", "uptime", "requests", "latency", "p95", "status code", "request id", "api health", "logs"],
        "aliases": ["operations metrics", "api performance", "server uptime", "request latency"],
        "content": (
            "Operations Metrics is an Admin-only view backed by GET /api/v1/operations/metrics. It reports "
            "status, generated_at, process uptime_seconds, requests_total, requests_in_sample_window, HTTP "
            "status_counts, average_latency_ms, and p95_latency_ms. The latency sample window is in memory "
            "and retains at most 2000 recent requests; metrics reset when the process restarts and are not a "
            "durable distributed monitoring system. The request middleware emits a request ID in X-Request-ID "
            "and structured logs containing method, route template, status code, and duration. It intentionally "
            "does not log credentials, headers, or query values. Health endpoints are /api/health and "
            "/api/health/ready; readiness checks database connectivity."
        ),
    },
    {
        "id": "user-management",
        "title": "User Management and role permissions",
        "keywords": ["user", "users", "user management", "administrator", "admin", "analyst", "viewer", "role", "permissions", "access", "account", "password", "login", "jwt", "authentication"],
        "aliases": ["manage users", "create user", "change role", "disable account", "who can access"],
        "content": (
            "Authentication uses POST /api/v1/auth/login and GET /api/v1/auth/me. Login returns a Bearer JWT "
            "that expires after 30 minutes. Passwords are stored as password hashes, not plaintext. User "
            "Management endpoints GET/POST /api/v1/users and PATCH /api/v1/users/{user_id} are Admin-only. "
            "Admins can create accounts with email, password of at least 12 characters, and role Admin, Analyst, "
            "or Viewer; they can change a user's role or active state. The system prevents an administrator "
            "from disabling or demoting their own account and prevents disabling/demoting the last active admin. "
            "Role policy: Admin has read/write access to all modules; Analyst can read assets, overview, audit "
            "events, compliance and risk correlation, and can write vulnerabilities, threats, incidents, and "
            "risk cases; Viewer has read-only access to those operational modules. Operations metrics, user "
            "administration, and audit integrity/checkpoints require Admin. Identity audit events are hidden "
            "from non-admin users. Never ask users to paste passwords, JWTs, API keys, or signing keys into chat."
        ),
    },
    {
        "id": "security-architecture",
        "title": "Security architecture and data boundaries",
        "keywords": ["security", "architecture", "jwt", "authentication", "authorization", "rbac", "least privilege", "cors", "headers", "postgresql", "database", "secrets", "api key"],
        "aliases": ["how is nexus secured", "security controls", "data protection", "backend security"],
        "content": (
            "NEXUS backend uses FastAPI, SQLAlchemy persistence, JWT bearer authentication, password hashing, "
            "and role/module authorization. JWT access tokens use HS256 and expire after 30 minutes; the server "
            "requires JWT_SECRET_KEY with at least 32 characters. Browser responses receive baseline headers "
            "including X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy. CORS "
            "is configured for the frontend origin and the project's Vercel preview hostname pattern. The "
            "production database is configured through DATABASE_URL. Secrets belong only in backend environment "
            "variables or an approved secret manager, never in frontend code, Git commits, or chat messages. "
            "Explain that authentication, role permissions, and data-source completeness are separate controls."
        ),
    },
    {
        "id": "cloud-devsecops",
        "title": "Cloud Security and DevSecOps concepts",
        "keywords": ["cloud security", "devsecops", "iam", "least privilege", "encryption", "logging", "network", "security group", "s3", "eks", "rds", "aws", "ci cd", "pipeline", "supply chain"],
        "aliases": ["cloud security best practices", "devsecops guide", "secure cloud architecture"],
        "content": (
            "Cloud security practices include least-privilege IAM, strong authentication, encryption in transit "
            "and at rest, network segmentation, secure secret storage, centralized logging, vulnerability "
            "management, tested backups, and continuous configuration assessment. DevSecOps integrates security "
            "checks into design, source control, code review, dependency scanning, CI/CD, deployment, and "
            "operations. Apply the cloud provider's shared-responsibility model: the provider secures some "
            "underlying infrastructure while customers remain responsible for their identities, data, "
            "configurations, and workloads according to each service. NEXUS currently teaches and tracks these "
            "concepts but does not claim that every external AWS control is automatically enforced."
        ),
    },
    {
        "id": "data-integrations",
        "title": "Current integrations, sample data, and product limitations",
        "keywords": ["integration", "aws connection", "live data", "real data", "sample", "demo", "telemetry", "scanner", "cloudtrail", "data source", "limitations", "connected"],
        "aliases": ["is nexus connected to aws", "are these real records", "where does data come from", "does nexus scan my cloud"],
        "content": (
            "Be transparent about the current product state. The repository seeds illustrative sample assets, "
            "vulnerability findings, threat detections, incidents, and NIST control assessments when their "
            "database modules are empty. The code explicitly says no live AWS telemetry and no live vulnerability "
            "scanner are connected; the CloudTrail, Config, authentication, and API events used for detections "
            "are deterministic sample events. Data changes made in the UI are persisted in the configured "
            "database, but persistence does not make the original seed data real-world telemetry. Do not claim "
            "AWS discovery, automatic scanning, production compliance certification, or live threat monitoring "
            "unless a future verified integration is implemented. If asked for the current value of a metric, "
            "say this Phase 1 assistant cannot query live NEXUS records."
        ),
    },
    {
        "id": "ai-assistant",
        "title": "NEXUS AI Assistant capabilities and limitations",
        "keywords": ["ai", "assistant", "chatbot", "help", "documentation", "knowledge base", "model", "provider", "api key", "rate limit", "cost"],
        "aliases": ["what can you do", "how does the assistant work", "can ai change data", "does assistant see my assets"],
        "content": (
            "NEXUS AI Assistant Phase 1 is an authenticated documentation guide. It receives the user's message, "
            "a short chat history, and the active UI module. It can explain implemented modules, workflows, "
            "fields, statuses, API behavior, role boundaries, and cloud security concepts. It does not query "
            "live assets, vulnerabilities, threats, incidents, users, audit records, or metrics; it cannot "
            "create/update records, execute commands, or perform remediation. An optional OpenAI-compatible "
            "provider is configured server-side using NEXUS_AI_API_KEY and NEXUS_AI_MODEL; the endpoint hostname "
            "must be trusted through NEXUS_AI_ALLOWED_HOSTS and HTTPS. Without provider credentials it uses the "
            "local curated knowledge base and makes no model-provider API call. Requests are limited to 20 per "
            "user per minute in the current process, messages to 2000 characters, and history to 12 messages. "
            "Do not share secrets or confidential customer data in prompts."
        ),
    },
]


def retrieve_knowledge(question: str, limit: int = 4, module: str | None = None) -> list[dict]:
    """Rank product-manual sections using exact token and alias overlap."""
    import re
    import unicodedata

    spanish_terms = {
        "amenaza": "threat", "amenazas": "threat",
        "deteccion": "detection", "detectar": "detection",
        "alerta": "alert", "alertas": "alert",
        "activo": "asset", "activos": "asset",
        "inventario": "inventory",
        "vulnerabilidad": "vulnerability", "vulnerabilidades": "vulnerability",
        "incidente": "incident", "incidentes": "incident",
        "cumplimiento": "compliance",
        "auditoria": "audit", "auditorias": "audit",
        "riesgo": "risk", "riesgos": "risk",
        "usuario": "user", "usuarios": "user",
        "operaciones": "operations",
        "control": "control", "controles": "control",
        "evidencia": "evidence", "evidencias": "evidence",
        "panel": "dashboard", "resumen": "overview",
        "modulo": "module", "modulos": "modules",
    }

    def tokens(value: str) -> set[str]:
        normalized = unicodedata.normalize("NFKD", value.lower()).encode("ascii", "ignore").decode("ascii")
        raw_tokens = set(re.findall(r"[a-z0-9+#.-]{2,}", normalized))
        return {spanish_terms.get(token, token) for token in raw_tokens}

    question_tokens = tokens(question)
    module_tokens = tokens(module or "")
    scored: list[tuple[int, dict]] = []
    for item in KNOWLEDGE:
        title_tokens = tokens(item["title"])
        keyword_tokens = tokens(" ".join(item["keywords"]))
        alias_tokens = [tokens(alias) for alias in item.get("aliases", [])]
        content_tokens = tokens(item["content"])
        score = len(question_tokens & keyword_tokens) * 3
        score += len(question_tokens & title_tokens) * 5
        score += len(question_tokens & content_tokens)
        if module_tokens & (title_tokens | keyword_tokens):
            score += 7
        if any(alias and alias <= question_tokens for alias in alias_tokens):
            score += 12
        if score:
            scored.append((score, item))
    scored.sort(key=lambda entry: entry[0], reverse=True)
    return [item for _, item in scored[:limit]]
