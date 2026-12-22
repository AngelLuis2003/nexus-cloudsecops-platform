"""Curated, versioned knowledge used by the NEXUS AI Assistant (Phase 1).

This content explains product behavior only. It intentionally contains no customer
records, credentials, live infrastructure state, or privileged operational data.
"""

KNOWLEDGE = [
    {
        "id": "overview",
        "title": "Overview and security posture",
        "keywords": ["overview", "dashboard", "posture", "metrics", "indicators", "score", "risk"],
        "content": (
            "Overview summarizes NEXUS security posture using information returned by the API. "
            "It includes monitored assets, critical findings, open incidents, compliance score, "
            "and threat level. These are application metrics, not a guarantee that every cloud "
            "resource in an external account has been discovered. Interpret a metric with its "
            "underlying module and record status."
        ),
    },
    {
        "id": "assets",
        "title": "Asset Inventory",
        "keywords": ["asset", "inventory", "cloud", "resource", "s3", "eks", "rds", "exposure", "public"],
        "content": (
            "Asset Inventory lists cloud assets tracked by NEXUS, including resource name and type, "
            "provider, region, environment, operational status, criticality, and public exposure. "
            "Public exposure means an asset is marked as reachable or exposed publicly in the "
            "inventory record; it is a risk signal that should be validated against the actual "
            "cloud configuration. The inventory is only as complete as its connected data sources."
        ),
    },
    {
        "id": "vulnerabilities",
        "title": "Vulnerability Management",
        "keywords": ["vulnerability", "vulnerabilities", "cve", "cvss", "critical", "high", "patch", "remediation", "finding"],
        "content": (
            "Vulnerability Management tracks findings with identifiers such as CVE, affected asset, "
            "severity, CVSS score, package/version, fixed version, status, and discovery date. "
            "Critical severity indicates a high-priority weakness and should trigger prompt triage. "
            "CVSS is a standardized severity score, not a direct measurement of the likelihood that "
            "a specific asset will be exploited. Prioritize using severity together with exposure, "
            "asset criticality, exploitability, compensating controls, and business impact. "
            "A remediation workflow status is not proof that a patch was successfully deployed; "
            "verify the affected asset and retest."
        ),
    },
    {
        "id": "threats",
        "title": "Threat Detection",
        "keywords": ["threat", "detection", "alert", "event", "evidence", "rule", "signal"],
        "content": (
            "Threat Detection presents detections with rule identifier, title, description, severity, "
            "related asset, event type, source, status, timestamp, and evidence. Analysts should "
            "validate the evidence and affected asset, correlate related events, determine whether "
            "the activity is expected, and escalate confirmed suspicious activity through Incident "
            "Response. A detection is an alert requiring triage, not by itself proof of compromise."
        ),
    },
    {
        "id": "incidents",
        "title": "Incident Response",
        "keywords": ["incident", "response", "containment", "investigation", "assigned", "notes", "severity"],
        "content": (
            "Incident Response records security incidents, including title, description, severity, "
            "related asset, assignee, status, response notes, and timestamps. A disciplined workflow "
            "is: validate the alert, scope affected assets and identities, preserve relevant evidence, "
            "contain safely under the organization's incident-response plan, eradicate the cause, "
            "recover, and document lessons learned. Do not perform destructive containment based "
            "only on an unverified alert."
        ),
    },
    {
        "id": "compliance",
        "title": "Compliance Center",
        "keywords": ["compliance", "nist", "framework", "control", "evidence", "implemented", "assessment"],
        "content": (
            "Compliance Center tracks framework controls and their assessment status, owner, evidence, "
            "and last assessment. A compliance percentage summarizes recorded control statuses; it "
            "is not a certification or independent audit opinion. Evidence should be current, relevant, "
            "and traceable to the control. Distinguish Implemented, Partially implemented, gaps, and "
            "Not assessed rather than treating missing evidence as proof of compliance."
        ),
    },
    {
        "id": "risk",
        "title": "Executive Risk Dashboard",
        "keywords": ["risk", "score", "correlation", "exposure", "criticality", "risk case", "treatment"],
        "content": (
            "The Executive Risk Dashboard correlates asset characteristics and active findings to "
            "produce risk scores, levels, contributing factors, and recommended actions. A score is "
            "a prioritization aid defined by the platform's risk logic, not a universal probability "
            "of breach. Review the listed factors, validate the underlying records, and document "
            "treatment decisions in a risk case where appropriate."
        ),
    },
    {
        "id": "audit",
        "title": "Audit Trail and integrity",
        "keywords": ["audit", "trail", "event", "signature", "hash", "chain", "checkpoint", "integrity"],
        "content": (
            "Audit Trail records security-relevant actions and changes with actor, module, entity, "
            "summary, and timestamp. Integrity verification checks cryptographic signatures and "
            "event-chain links where available. A legacy unsigned event is not the same as an invalid "
            "signature. Portable checkpoints can be exported and later verified; an exported file "
            "must be retained securely outside the application and its database."
        ),
    },
    {
        "id": "security-basics",
        "title": "Cloud Security and DevSecOps basics",
        "keywords": ["cloud security", "devsecops", "iam", "least privilege", "encryption", "logging", "network", "security group", "best practice"],
        "content": (
            "Cloud security best practices include least-privilege identity and access management, "
            "strong authentication, encryption in transit and at rest, network segmentation, secure "
            "secrets management, centralized logging and monitoring, vulnerability remediation, "
            "tested backups, and continuous configuration assessment. DevSecOps integrates security "
            "checks into design, code review, CI/CD, deployment, and operations. Tailor controls to "
            "the threat model and shared-responsibility boundaries of each cloud service."
        ),
    },
    {
        "id": "risk-severity",
        "title": "Severity and risk interpretation",
        "keywords": ["severity", "critical", "high", "medium", "low", "cvss", "risk level", "priority"],
        "content": (
            "Severity describes the seriousness of a finding; risk considers the likelihood and "
            "impact in a particular environment. Critical and High findings normally warrant urgent "
            "review, but priority should also account for public exposure, asset criticality, active "
            "exploitation evidence, business impact, and available mitigations. Never infer a live "
            "incident or exact exploitability from a severity label alone."
        ),
    },
]

def retrieve_knowledge(question: str, limit: int = 3) -> list[dict]:
    """Return the most relevant curated knowledge sections using simple token overlap."""
    import re

    tokens = set(re.findall(r"[a-z0-9+#.-]{3,}", question.lower()))
    scored = []
    for item in KNOWLEDGE:
        corpus = " ".join([item["title"], *item["keywords"], item["content"]]).lower()
        score = sum(1 for token in tokens if token in corpus)
        if score:
            scored.append((score, item))
    scored.sort(key=lambda entry: entry[0], reverse=True)
    return [item for _, item in scored[:limit]]
