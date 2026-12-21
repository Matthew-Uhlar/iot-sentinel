"""Deterministic rule-based risk scoring engine for IoT Sentinel (Phase 2).

Every risk score and finding in Phase 2 comes from explicit, testable rules so
results are reproducible and easy to explain. The Phase 6 AI agent later builds
on these facts by correlating software hints against the NVD CVE database.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from iot_sentinel_agent.models import DeviceRecord, RiskFinding, RiskLevel

_ADMIN_TITLE_PATTERN = re.compile(
    r"(admin|login|sign\s*in|router|gateway|camera|ipcam|nvr|config|setup|web\s*management)",
    re.IGNORECASE,
)

# Embedded servers well known for legacy/unmaintained firmware or historical CVEs.
_LEGACY_SERVER_PATTERN = re.compile(
    r"\b(Boa/0\.9[0-9]|RomPager/4\.|GoAhead-Webs|Micro_httpd|thttpd/2\.)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RiskAssessment:
    """Aggregated deterministic risk score, findings and alerts for one device."""

    risk_score: int
    risk_level: RiskLevel
    is_new_device: bool
    findings: list[RiskFinding] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)


def score_to_level(score: int) -> RiskLevel:
    """Map numeric risk score (0 to 100) to a categorical severity level."""
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def device_identity_key(device: DeviceRecord) -> str:
    """Prefer MAC address as stable device identity, falling back to IP."""
    return device.mac if device.mac else device.ip


def evaluate_device_risk(
    device: DeviceRecord,
    *,
    known_identities: set[str] | None = None,
) -> RiskAssessment:
    """Evaluate all Phase 2 deterministic risk rules against an enriched DeviceRecord."""
    findings: list[RiskFinding] = []
    alerts: list[str] = []

    ports_by_num = {p.port: p for p in device.open_ports}
    open_port_nums = set(ports_by_num.keys())

    # Rule 1: Telnet open (High)
    if 23 in open_port_nums:
        telnet_obs = ports_by_num[23]
        findings.append(
            RiskFinding(
                rule_id="telnet_open",
                severity="high",
                points=45,
                title="Telnet port 23 is open",
                detail=(
                    "Telnet transmits credentials and commands in plaintext and is "
                    "a primary target for IoT malware."
                ),
                evidence={
                    "port": 23,
                    "banner": telnet_obs.banner.value if telnet_obs.banner else None,
                },
                recommendation=(
                    "Disable Telnet in the device settings or isolate this device "
                    "from the main LAN."
                ),
            )
        )

    # Rule 2: Unencrypted HTTP admin page (Medium)
    plain_http_ports = [p for p in (80, 8080) if p in open_port_nums]
    has_https = bool(open_port_nums.intersection({443, 8443}))
    if plain_http_ports:
        admin_titles = [
            ports_by_num[p].http_title.value
            for p in plain_http_ports
            if ports_by_num[p].http_title is not None
            and _ADMIN_TITLE_PATTERN.search(ports_by_num[p].http_title.value)
        ]
        if (not has_https) or admin_titles:
            findings.append(
                RiskFinding(
                    rule_id="unencrypted_admin_page",
                    severity="medium",
                    points=25,
                    title="Unencrypted HTTP web interface exposed",
                    detail=(
                        "An HTTP interface is reachable without HTTPS encryption, "
                        "which can expose login credentials and configuration traffic "
                        "on the local network."
                    ),
                    evidence={
                        "http_ports": plain_http_ports,
                        "https_present": has_https,
                        "matched_titles": admin_titles,
                    },
                    recommendation=(
                        "Enable HTTPS-only administration if supported or restrict "
                        "access to a segmented IoT network."
                    ),
                )
            )

    # Rule 3: UPnP / SSDP exposed (Medium)
    if device.ssdp_info:
        findings.append(
            RiskFinding(
                rule_id="upnp_exposed",
                severity="medium",
                points=20,
                title="UPnP / SSDP service exposed",
                detail=(
                    "The device responds to SSDP discovery on the LAN. Exposed UPnP "
                    "services increase local attack surface and on routers can allow "
                    "automatic port forwarding."
                ),
                evidence={
                    "ssdp_entries": [entry.value for entry in device.ssdp_info],
                },
                recommendation=(
                    "Disable UPnP on routers and smart devices if no application "
                    "explicitly requires automatic port mapping."
                ),
            )
        )

    # Rule 4: Plaintext IoT protocols (RTSP / MQTT) exposed (Medium)
    plaintext_iot_ports = sorted(open_port_nums.intersection({554, 1883}))
    if plaintext_iot_ports:
        findings.append(
            RiskFinding(
                rule_id="plaintext_iot_protocol",
                severity="medium",
                points=20,
                title="Unencrypted IoT protocol port open",
                detail=(
                    "Unencrypted RTSP (554) or MQTT (1883) ports can allow local "
                    "eavesdropping or unauthorized stream and topic access if "
                    "authentication is weak."
                ),
                evidence={"ports": plaintext_iot_ports},
                recommendation=(
                    "Require authentication and TLS (MQTTS/RTSPS) where supported "
                    "and isolate IoT devices from personal computers."
                ),
            )
        )

    # Rule 5: Unknown device (Medium)
    if device.device_type == "unknown":
        findings.append(
            RiskFinding(
                rule_id="unknown_device",
                severity="medium",
                points=20,
                title="Unidentified device on network",
                detail=(
                    "This device could not be identified from its MAC vendor, "
                    "hostname, mDNS/SSDP announcements or open ports."
                ),
                evidence={
                    "mac": device.mac,
                    "mac_randomized": device.mac_randomized,
                    "vendor": device.vendor,
                },
                recommendation=(
                    "Verify whether you recognize this device on your router client "
                    "list and label or isolate it if unexpected."
                ),
            )
        )

    # Rule 6: Newly appeared device compared to a prior scan baseline (Alert)
    is_new_device = False
    if known_identities is not None:
        identity = device_identity_key(device)
        if identity not in known_identities:
            is_new_device = True
            alert_msg = (
                f"New device appeared on network: {device.ip} "
                f"(mac={device.mac or 'unknown'}, type={device.device_type})"
            )
            alerts.append(alert_msg)
            findings.append(
                RiskFinding(
                    rule_id="newly_appeared_device",
                    severity="medium",
                    points=15,
                    title="Newly appeared device",
                    detail=(
                        "This device was not present in the previous baseline scan "
                        "and should be verified."
                    ),
                    evidence={
                        "ip": device.ip,
                        "mac": device.mac,
                        "device_type": device.device_type,
                    },
                    recommendation=(
                        "Confirm this device belongs to your household before "
                        "allowing unrestricted LAN access."
                    ),
                )
            )

    # Rule 7: Legacy or versioned firmware/server banner (flagged for Phase 6 CVE lookup)
    if device.software_hints:
        hint_values = [h.value for h in device.software_hints]
        legacy_matches = [v for v in hint_values if _LEGACY_SERVER_PATTERN.search(v)]
        if legacy_matches:
            findings.append(
                RiskFinding(
                    rule_id="legacy_firmware_banner",
                    severity="medium",
                    points=25,
                    title="Legacy embedded web server detected",
                    detail=(
                        "Device exposes a server banner commonly found on outdated "
                        "or unmaintained IoT firmware."
                    ),
                    evidence={
                        "legacy_banners": legacy_matches,
                        "all_software_hints": hint_values,
                        "phase6_cve_check": True,
                    },
                    recommendation=(
                        "Check for manufacturer firmware updates and run the Phase 6 "
                        "NVD CVE check against this software version."
                    ),
                )
            )
        else:
            findings.append(
                RiskFinding(
                    rule_id="versioned_software_banner",
                    severity="low",
                    points=10,
                    title="Versioned software banner exposed",
                    detail=(
                        "Device advertises exact software version strings that should "
                        "be checked against known vulnerabilities in Phase 6."
                    ),
                    evidence={
                        "software_hints": hint_values,
                        "phase6_cve_check": True,
                    },
                    recommendation=(
                        "Keep firmware updated and verify these versions against NVD "
                        "CVE records in Phase 6."
                    ),
                )
            )

    total_score = min(100, sum(f.points for f in findings))
    level = score_to_level(total_score)

    return RiskAssessment(
        risk_score=total_score,
        risk_level=level,
        is_new_device=is_new_device,
        findings=findings,
        alerts=alerts,
    )
