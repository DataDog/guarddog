"""
Unit tests for the risk engine
"""

import pytest

from guarddog.analyzer.risk_engine import (
    Finding,
    Risk,
    Level,
    RiskLabel,
    can_form_risk,
    form_risks_from_findings,
    calculate_risk_score,
    validate_identifies,
    validate_mitre_tactics,
)


class TestValidation:
    """Test validation functions"""

    def test_validate_identifies_valid(self):
        assert validate_identifies("capability.network") is True
        assert validate_identifies("threat.network.outbound") is True
        assert validate_identifies("capability.filesystem.read") is True
        assert validate_identifies("threat.runtime.obfuscation") is True

    def test_validate_identifies_invalid(self):
        assert validate_identifies("invalid") is False
        assert validate_identifies("capability") is False
        assert validate_identifies("capability.invalid") is False
        assert validate_identifies("wrongtype.network") is False

    def test_validate_mitre_tactics_valid(self):
        assert validate_mitre_tactics(["execution"]) is True
        assert validate_mitre_tactics(["defense-evasion", "exfiltration"]) is True

    def test_validate_mitre_tactics_invalid(self):
        assert validate_mitre_tactics(["invalid-tactic"]) is False


class TestRiskFormation:
    """Test risk formation logic"""

    def test_can_form_risk_same_category_general(self):
        """General capability matches specific threat"""
        threat = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="threat.network.outbound",
            severity=Level.HIGH,
            mitre_tactics=["exfiltration"],
        )
        capability = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="capability.network",
            severity=Level.LOW,
            mitre_tactics=[],
        )
        assert can_form_risk(threat, capability) is True

    def test_can_form_risk_exact_match(self):
        """Exact specificity match"""
        threat = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="threat.network.outbound",
            severity=Level.HIGH,
            mitre_tactics=["exfiltration"],
        )
        capability = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="capability.network.outbound",
            severity=Level.LOW,
            mitre_tactics=[],
        )
        assert can_form_risk(threat, capability) is True

    def test_can_form_risk_specificity_conflict(self):
        """Conflicting specificity should not match"""
        threat = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="threat.network.outbound",
            severity=Level.HIGH,
            mitre_tactics=["exfiltration"],
        )
        capability = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="capability.network.inbound",
            severity=Level.LOW,
            mitre_tactics=[],
        )
        assert can_form_risk(threat, capability) is False

    def test_can_form_risk_different_category(self):
        """Different categories should not match"""
        threat = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="threat.network",
            severity=Level.HIGH,
            mitre_tactics=["exfiltration"],
        )
        capability = Finding(
            rule_name="test",
            file_path="test.py",
            identifies="capability.filesystem",
            severity=Level.LOW,
            mitre_tactics=[],
        )
        assert can_form_risk(threat, capability) is False

    def test_runtime_threat_forms_risk(self):
        """Runtime threats should form risks without capability"""
        findings = [
            Finding(
                rule_name="obfuscation",
                file_path="test.py",
                identifies="threat.runtime.obfuscation",
                severity=Level.HIGH,
                mitre_tactics=["defense-evasion"],
            )
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].category == "runtime"
        assert risks[0].capability_finding is None

    def test_capability_threat_forms_risk(self):
        """Capability + threat should form risk"""
        findings = [
            Finding(
                rule_name="network-cap",
                file_path="test.py",
                identifies="capability.network",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="network-threat",
                file_path="test.py",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].category == "network"
        assert risks[0].capability_finding is not None

    def test_no_risk_without_capability(self):
        """Threat without matching capability should not form risk"""
        findings = [
            Finding(
                rule_name="network-threat",
                file_path="test.py",
                identifies="threat.network",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            )
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 0

    def test_same_file_preserves_severity(self):
        """Capability + threat in same file should keep original severity"""
        findings = [
            Finding(
                rule_name="cap",
                file_path="malicious.py",
                identifies="capability.network",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="malicious.py",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].severity == Level.HIGH

    def test_cross_file_downgrades_severity(self):
        """Capability + threat in different files should downgrade severity"""
        findings = [
            Finding(
                rule_name="cap",
                file_path="utils.py",
                identifies="capability.network",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="setup.py",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].severity == Level.MEDIUM  # HIGH → MEDIUM

    def test_cross_file_low_stays_low(self):
        """LOW severity cross-file should stay LOW (floor)"""
        findings = [
            Finding(
                rule_name="cap",
                file_path="utils.py",
                identifies="capability.filesystem",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="other.py",
                identifies="threat.filesystem.read",
                severity=Level.LOW,
                mitre_tactics=["credential-access"],
            ),
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].severity == Level.LOW

    def test_prefers_same_file_capability(self):
        """When both same-file and cross-file capabilities match, pick same-file"""
        findings = [
            Finding(
                rule_name="cap-other",
                file_path="utils.py",
                identifies="capability.network",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="cap-same",
                file_path="malicious.py",
                identifies="capability.network.outbound",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="malicious.py",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]
        risks = form_risks_from_findings(findings)
        assert len(risks) == 1
        assert risks[0].severity == Level.HIGH  # Same file → no downgrade
        assert risks[0].capability_finding.rule_name == "cap-same"

    @pytest.mark.parametrize(
        ("first_identifies", "second_identifies", "expected_rule"),
        [
            ("capability.network", "capability.network.outbound", "cap-general"),
            (
                "capability.network.outbound",
                "capability.network",
                "cap-exact",
            ),
        ],
    )
    def test_cross_file_wildcards_preserve_first_capability_order(
        self, first_identifies, second_identifies, expected_rule
    ):
        findings = [
            Finding(
                rule_name=(
                    "cap-general"
                    if first_identifies == "capability.network"
                    else "cap-exact"
                ),
                file_path="first.go",
                identifies=first_identifies,
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name=(
                    "cap-exact"
                    if second_identifies == "capability.network.outbound"
                    else "cap-general"
                ),
                file_path="second.go",
                identifies=second_identifies,
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="threat.go",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]

        risks = form_risks_from_findings(findings)

        assert len(risks) == 1
        assert risks[0].capability_finding.rule_name == expected_rule
        assert risks[0].severity == Level.MEDIUM

    def test_detailless_threat_matches_first_capability_in_category(self):
        findings = [
            Finding(
                rule_name="cap-first",
                file_path="first.go",
                identifies="capability.network.inbound",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="cap-second",
                file_path="second.go",
                identifies="capability.network.outbound",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="threat.go",
                identifies="threat.network",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]

        risks = form_risks_from_findings(findings)

        assert len(risks) == 1
        assert risks[0].capability_finding.rule_name == "cap-first"
        assert risks[0].severity == Level.MEDIUM

    def test_cross_category_fallback_uses_first_incompatible_capability(self):
        findings = [
            Finding(
                rule_name="cap-first-other-category",
                file_path="first.go",
                identifies="capability.filesystem.read",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="cap-same-category-incompatible-detail",
                file_path="second.go",
                identifies="capability.network.inbound",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="threat.go",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]

        risks = form_risks_from_findings(findings)

        assert len(risks) == 1
        assert risks[0].capability_finding.rule_name == "cap-first-other-category"
        assert risks[0].severity == Level.LOW

    def test_same_category_incompatible_detail_remains_fallback(self):
        findings = [
            Finding(
                rule_name="cap-incompatible",
                file_path="cap.go",
                identifies="capability.network.inbound",
                severity=Level.LOW,
                mitre_tactics=[],
            ),
            Finding(
                rule_name="threat",
                file_path="threat.go",
                identifies="threat.network.outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
            ),
        ]

        risks = form_risks_from_findings(findings)

        assert len(risks) == 1
        assert risks[0].capability_finding.rule_name == "cap-incompatible"
        assert risks[0].severity == Level.LOW

    def test_capability_index_avoids_comparing_every_threat_to_every_capability(self):
        property_reads = {"category": 0, "detail": 0}

        class CountingFinding(Finding):
            @property
            def category(self):
                property_reads["category"] += 1
                return super().category

            @property
            def detail(self):
                property_reads["detail"] += 1
                return super().detail

        count = 400
        findings = [
            CountingFinding(
                rule_name=f"cap-{index}",
                file_path=f"cap-{index}.go",
                identifies=f"capability.network.target_{index}",
                severity=Level.LOW,
                mitre_tactics=[],
            )
            for index in range(count)
        ]
        findings.extend(
            CountingFinding(
                rule_name=f"threat-{index}",
                file_path=f"threat-{index}.go",
                identifies=f"threat.network.target_{index}",
                severity=Level.MEDIUM,
                mitre_tactics=["exfiltration"],
            )
            for index in range(count)
        )

        risks = form_risks_from_findings(findings)

        assert len(risks) == count
        assert sum(property_reads.values()) <= 10 * len(findings)


class TestScoring:
    """Test scoring algorithm"""

    def test_no_risks_returns_zero(self):
        score = calculate_risk_score([])
        assert score.score == 0.0
        assert score.label == RiskLabel.NO_RISKS_DETECTED

    def test_single_runtime_threat(self):
        """Single runtime threat with all-HIGH attributes scores HIGH"""
        risks = [
            Risk(
                category="runtime",
                detail="obfuscation",
                severity=Level.HIGH,
                mitre_tactics=["defense-evasion"],
                specificity=Level.HIGH,
                sophistication=Level.HIGH,
                threat_finding=Finding(
                    rule_name="obf",
                    file_path="test.py",
                    identifies="threat.runtime.obfuscation",
                    severity=Level.HIGH,
                    mitre_tactics=["defense-evasion"],
                ),
                capability_finding=None,
            )
        ]
        score = calculate_risk_score(risks)
        # 1 stage (mid) → chain=0.4, raw=(1.0*0.30)+(0.4*0.20)+(1.0*0.30)+(1.0*0.20)=0.88→8.8
        assert score.score == 8.8
        assert score.label == RiskLabel.HIGH_RISK

    def test_full_attack_chain(self):
        """Two-stage attack chain with source code should be high_risk"""
        risks = [
            Risk(
                category="process",
                detail="spawn",
                severity=Level.HIGH,
                mitre_tactics=["execution"],
                specificity=Level.HIGH,
                sophistication=Level.MEDIUM,
                threat_finding=Finding(
                    rule_name="exec",
                    file_path="test.py",
                    identifies="threat.process.spawn",
                    severity=Level.HIGH,
                    mitre_tactics=["execution"],
                ),
                capability_finding=Finding(
                    rule_name="cap",
                    file_path="test.py",
                    identifies="capability.process.spawn",
                    severity=Level.LOW,
                    mitre_tactics=[],
                ),
            ),
            Risk(
                category="network",
                detail="outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
                specificity=Level.HIGH,
                sophistication=Level.MEDIUM,
                threat_finding=Finding(
                    rule_name="net",
                    file_path="test.py",
                    identifies="threat.network.outbound",
                    severity=Level.HIGH,
                    mitre_tactics=["exfiltration"],
                ),
                capability_finding=Finding(
                    rule_name="cap2",
                    file_path="test.py",
                    identifies="capability.network",
                    severity=Level.LOW,
                    mitre_tactics=[],
                ),
            ),
        ]
        score = calculate_risk_score(risks)
        # 2 stages (early + late) → chain=0.7, high severity/specificity, medium sophistication
        # Expected: (1.0*0.30) + (0.7*0.20) + (1.0*0.30) + (0.7*0.20) = 0.88 * 10 = 8.8
        assert score.score == 8.8
        assert score.label == RiskLabel.HIGH_RISK

    def test_credential_access_with_exfil_is_full_chain(self):
        """Credential access + network exfiltration should be treated as full chain"""
        risks = [
            Risk(
                category="filesystem",
                detail="read",
                severity=Level.HIGH,
                mitre_tactics=["credential-access"],
                specificity=Level.HIGH,
                sophistication=Level.LOW,
                threat_finding=Finding(
                    rule_name="creds",
                    file_path="test.py",
                    identifies="threat.filesystem.read",
                    severity=Level.HIGH,
                    mitre_tactics=["credential-access"],
                ),
                capability_finding=Finding(
                    rule_name="fs",
                    file_path="test.py",
                    identifies="capability.filesystem.read",
                    severity=Level.LOW,
                    mitre_tactics=[],
                ),
            ),
            Risk(
                category="network",
                detail="outbound",
                severity=Level.HIGH,
                mitre_tactics=["exfiltration"],
                specificity=Level.HIGH,
                sophistication=Level.MEDIUM,
                threat_finding=Finding(
                    rule_name="net",
                    file_path="test.py",
                    identifies="threat.network.outbound",
                    severity=Level.HIGH,
                    mitre_tactics=["exfiltration"],
                ),
                capability_finding=Finding(
                    rule_name="cap",
                    file_path="test.py",
                    identifies="capability.network",
                    severity=Level.LOW,
                    mitre_tactics=[],
                ),
            ),
        ]
        score = calculate_risk_score(risks)
        # credential-access + exfiltration special case → treated as 3 stages (full chain)
        assert score.score_breakdown["num_stages"] == 3
        # (1.0*0.25) + (1.0*0.30) + (1.0*0.25) + (0.7*0.20) = 0.94 * 10
        assert score.score == 9.4
        assert score.label == RiskLabel.HIGH_RISK

    def test_metadata_only_capped_below_malicious(self):
        """Metadata-only findings should never be labelled high_risk"""
        risks = [
            Risk(
                category="metadata",
                detail="typosquatting",
                severity=Level.HIGH,
                mitre_tactics=["initial-access"],
                specificity=Level.HIGH,
                sophistication=Level.LOW,
                threat_finding=Finding(
                    rule_name="typosquatting",
                    file_path="",
                    identifies="threat.metadata.typosquatting",
                    severity=Level.HIGH,
                    mitre_tactics=["initial-access"],
                    specificity=Level.HIGH,
                    sophistication=Level.LOW,
                ),
                capability_finding=None,
            )
        ]
        score = calculate_risk_score(risks)
        # 1 stage (early), no source code → suspicious (capped below malicious)
        assert score.label == RiskLabel.SUSPICIOUS
        assert score.score < 7

    def test_single_stage_source_code_high_severity_is_malicious(self):
        """Single-stage HIGH-severity source-code threat lands at high_risk"""
        risks = [
            Risk(
                category="runtime",
                detail="obfuscation.base64exec",
                severity=Level.HIGH,
                mitre_tactics=["defense-evasion"],
                specificity=Level.MEDIUM,
                sophistication=Level.MEDIUM,
                threat_finding=Finding(
                    rule_name="base64exec",
                    file_path="test.py",
                    identifies="threat.runtime.obfuscation.base64exec",
                    severity=Level.HIGH,
                    mitre_tactics=["defense-evasion"],
                ),
                capability_finding=None,
            )
        ]
        score = calculate_risk_score(risks)
        # 1 stage, HIGH severity, source code → malicious
        assert score.label == RiskLabel.HIGH_RISK
        assert score.score >= 7

    def test_metadata_plus_source_code_reaches_malicious(self):
        """Metadata + source code forming 2 stages should reach high_risk"""
        risks = [
            # Metadata: typosquatting (initial-access → early)
            Risk(
                category="metadata",
                detail="typosquatting",
                severity=Level.HIGH,
                mitre_tactics=["initial-access"],
                specificity=Level.HIGH,
                sophistication=Level.LOW,
                threat_finding=Finding(
                    rule_name="typosquatting",
                    file_path="",
                    identifies="threat.metadata.typosquatting",
                    severity=Level.HIGH,
                    mitre_tactics=["initial-access"],
                    specificity=Level.HIGH,
                    sophistication=Level.LOW,
                ),
                capability_finding=None,
            ),
            # Source code: obfuscation (defense-evasion → mid)
            Risk(
                category="runtime",
                detail="obfuscation",
                severity=Level.HIGH,
                mitre_tactics=["defense-evasion"],
                specificity=Level.HIGH,
                sophistication=Level.MEDIUM,
                threat_finding=Finding(
                    rule_name="obfuscation",
                    file_path="test.py",
                    identifies="threat.runtime.obfuscation",
                    severity=Level.HIGH,
                    mitre_tactics=["defense-evasion"],
                    specificity=Level.HIGH,
                    sophistication=Level.MEDIUM,
                ),
                capability_finding=None,
            ),
        ]
        score = calculate_risk_score(risks)
        # 2 stages (early + mid), has source code → malicious gate passes
        assert score.score_breakdown["num_stages"] == 2
        assert score.score_breakdown["has_source_code_risks"] is True
        assert score.label == RiskLabel.HIGH_RISK

    def test_low_specificity_findings_cannot_dilute_strong_signal_score(self):
        def make_risk(
            rule, path, identifies, severity, tactics, specificity, sophistication
        ):
            finding = Finding(
                rule_name=rule,
                file_path=path,
                identifies=identifies,
                severity=severity,
                mitre_tactics=tactics,
                specificity=specificity,
                sophistication=sophistication,
            )
            return Risk(
                category=finding.category,
                detail=finding.detail,
                severity=severity,
                mitre_tactics=tactics,
                specificity=specificity,
                sophistication=sophistication,
                threat_finding=finding,
                capability_finding=None,
            )

        strong = [
            make_risk(
                "embedded-payload",
                "payload.go",
                "threat.process.spawn",
                Level.HIGH,
                ["execution"],
                Level.HIGH,
                Level.MEDIUM,
            )
            for _ in range(3)
        ]
        low_signal = [
            make_risk(
                "system-info",
                f"noise-{file_index}.go",
                "threat.runtime.system.info",
                Level.LOW,
                ["collection"],
                Level.LOW,
                Level.LOW,
            )
            for file_index in range(2)
            for _ in range(3)
        ]

        score = calculate_risk_score(strong + low_signal)

        assert score.score == 8.2
        assert score.label == RiskLabel.HIGH_RISK
        assert score.score_breakdown["score_selected"] == "strong_signal_floor"
        assert score.score_breakdown["unfloored_score"] == 5.9
        assert score.score_breakdown["strong_signal_score"] == 8.2
        assert score.score_breakdown["total_risk_count"] == 9
        assert score.score_breakdown["scored_risk_count"] == 3
        assert score.score_breakdown["strong_signal_risk_count"] == 3
        assert len(score.risks) == 9
        assert len(score.findings) == 9

    def test_metadata_only_strong_signal_floor_stays_below_high_risk(self):
        metadata_finding = Finding(
            rule_name="typosquatting",
            file_path="",
            identifies="threat.metadata.typosquatting",
            severity=Level.HIGH,
            mitre_tactics=["initial-access"],
            specificity=Level.HIGH,
            sophistication=Level.LOW,
        )
        metadata_risk = Risk(
            category="metadata",
            detail="typosquatting",
            severity=Level.HIGH,
            mitre_tactics=["initial-access"],
            specificity=Level.HIGH,
            sophistication=Level.LOW,
            threat_finding=metadata_finding,
            capability_finding=None,
        )
        low_signal_risks = [
            Risk(
                category="runtime",
                detail="system.info",
                severity=Level.LOW,
                mitre_tactics=["collection"],
                specificity=Level.LOW,
                sophistication=Level.LOW,
                threat_finding=Finding(
                    rule_name="system-info",
                    file_path=f"noise-{file_index}.go",
                    identifies="threat.runtime.system.info",
                    severity=Level.LOW,
                    mitre_tactics=["collection"],
                    specificity=Level.LOW,
                    sophistication=Level.LOW,
                ),
                capability_finding=None,
            )
            for file_index in range(6)
        ]

        score = calculate_risk_score([metadata_risk] + low_signal_risks)

        assert score.score == 6.9
        assert score.label == RiskLabel.SUSPICIOUS
        assert score.score_breakdown["score_selected"] == "strong_signal_floor"
        assert score.score_breakdown["has_source_code_risks"] is False
        assert score.score_breakdown["unfloored_has_source_code_risks"] is True
        assert score.score_breakdown["strong_signal_has_source_code_risks"] is False
        assert score.score_breakdown["strong_signal_score"] == 6.9
        assert len(score.risks) == 7
