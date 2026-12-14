from app.routers.risk_correlation import calculate_risk


def test_calculates_risk_from_criticality_public_exposure_and_findings():
    asset = {
        "id": "asset-1",
        "name": "Production database",
        "criticality": "high",
        "public_exposure": True,
    }
    vulnerabilities = [{"severity": "critical", "status": "open"}]
    threats = [{"severity": "high", "status": "active"}]

    result = calculate_risk(asset, vulnerabilities, threats)

    assert result["risk_score"] == 70
    assert result["risk_level"] == "High"
    assert result["vulnerability_count"] == 1
    assert result["threat_count"] == 1


def test_public_exposure_adds_twenty_points():
    asset = {"criticality": "medium", "public_exposure": True}

    result = calculate_risk(asset, [], [])

    assert result["risk_score"] == 35
    assert result["risk_level"] == "Medium"
    assert result["public_exposure"] is True


def test_inactive_vulnerabilities_and_threats_are_excluded():
    asset = {"criticality": "high", "public_exposure": False}
    vulnerabilities = [
        {"severity": "critical", "status": "closed"},
        {"severity": "high", "status": "false_positive"},
        {"severity": "medium", "status": "open"},
    ]
    threats = [
        {"severity": "critical", "status": "resolved"},
        {"severity": "high", "status": "active"},
    ]

    result = calculate_risk(asset, vulnerabilities, threats)

    assert result["risk_score"] == 41
    assert result["vulnerability_count"] == 1
    assert result["threat_count"] == 1


def test_vulnerability_and_threat_points_are_capped_at_thirty_each():
    asset = {"criticality": "critical", "public_exposure": True}
    vulnerabilities = [
        {"severity": "critical", "status": "open"}
        for _ in range(4)
    ]
    threats = [
        {"severity": "critical", "status": "active"}
        for _ in range(4)
    ]

    result = calculate_risk(asset, vulnerabilities, threats)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "Critical"
    assert result["vulnerability_count"] == 4
    assert result["threat_count"] == 4


def test_unknown_criticality_uses_lowest_default_points():
    asset = {"criticality": "unclassified", "public_exposure": False}

    result = calculate_risk(asset, [], [])

    assert result["risk_score"] == 5
    assert result["risk_level"] == "Low"


def test_risk_levels_follow_the_defined_thresholds():
    low = calculate_risk({"criticality": "low"}, [], [])
    medium = calculate_risk({"criticality": "high"}, [], [])
    high = calculate_risk(
        {"criticality": "high"},
        [
            {"severity": "critical", "status": "open"},
            {"severity": "critical", "status": "open"},
        ],
        [],
    )
    critical = calculate_risk(
        {"criticality": "critical", "public_exposure": True},
        [
            {"severity": "critical", "status": "open"},
            {"severity": "critical", "status": "open"},
            {"severity": "critical", "status": "open"},
        ],
        [],
    )

    assert (low["risk_score"], low["risk_level"]) == (5, "Low")
    assert (medium["risk_score"], medium["risk_level"]) == (25, "Medium")
    assert (high["risk_score"], high["risk_level"]) == (55, "High")
    assert (critical["risk_score"], critical["risk_level"]) == (85, "Critical")
