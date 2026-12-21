"""Evidence-based device fingerprinting classifier for IoT Sentinel.

Combines independent deterministic clues (MAC vendor, hostname patterns, mDNS
service types, SSDP headers, open ports, HTTP page titles and gateway IP
position) to classify a device into a category with a transparent confidence
score and human-readable reasons.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from iot_sentinel_agent.models import DeviceRecord, DeviceType, UntrustedText

MIN_CLASSIFICATION_SCORE = 0.30

_SOFTWARE_BANNER_PATTERN = re.compile(
    r"\b("
    r"lighttpd/[0-9A-Za-z._-]+|"
    r"Boa/[0-9A-Za-z._-]+|"
    r"GoAhead[-/][0-9A-Za-z._-]+|"
    r"RomPager/[0-9A-Za-z._-]+|"
    r"MiniUPnPd/[0-9A-Za-z._-]+|"
    r"OpenSSH[_-][0-9A-Za-z._-]+|"
    r"Dropbear[_/\s-][0-9A-Za-z._-]+|"
    r"BusyBox(?:\s+v?[0-9A-Za-z._-]+)?|"
    r"nginx/[0-9A-Za-z._-]+|"
    r"Apache/[0-9A-Za-z._-]+|"
    r"UPnP/[0-9.]+|"
    r"Micro_httpd|"
    r"thttpd/[0-9A-Za-z._-]+"
    r")",
    re.IGNORECASE,
)

# (substring_pattern, device_type, weight)
_VENDOR_RULES: tuple[tuple[str, DeviceType, float], ...] = (
    ("hikvision", "camera", 0.65),
    ("dahua", "camera", 0.65),
    ("reolink", "camera", 0.65),
    ("axis communications", "camera", 0.65),
    ("amcrest", "camera", 0.60),
    ("wyze", "camera", 0.55),
    ("ring", "camera", 0.55),
    ("arlo", "camera", 0.60),
    ("eufy", "camera", 0.50),
    ("roku", "tv", 0.65),
    ("vizio", "tv", 0.60),
    ("lg electronics", "tv", 0.45),
    ("hisense", "tv", 0.55),
    ("tcl", "tv", 0.45),
    ("sony", "tv", 0.35),
    ("sonos", "smart_speaker", 0.70),
    ("bose", "smart_speaker", 0.50),
    ("hewlett packard", "printer", 0.45),
    ("hp inc", "printer", 0.40),
    ("seiko epson", "printer", 0.65),
    ("epson", "printer", 0.60),
    ("canon", "printer", 0.55),
    ("brother industries", "printer", 0.65),
    ("lexmark", "printer", 0.65),
    ("tuya", "smart_plug", 0.60),
    ("shelly", "smart_plug", 0.60),
    ("allterco", "smart_plug", 0.60),
    ("espressif", "smart_plug", 0.40),
    ("belkin", "smart_plug", 0.35),
    ("philips lighting", "iot_hub", 0.60),
    ("signify", "iot_hub", 0.60),
    ("raspberry pi", "iot_hub", 0.45),
    ("sercomm", "router", 0.60),
    ("sagemcom", "router", 0.60),
    ("ubiquiti", "router", 0.60),
    ("netgear", "router", 0.55),
    ("linksys", "router", 0.55),
    ("arris", "router", 0.60),
    ("tp-link", "router", 0.35),
    ("cisco", "router", 0.45),
    ("eero", "router", 0.65),
    ("apple", "phone", 0.35),
    ("samsung", "phone", 0.35),
    ("google", "phone", 0.30),
    ("oneplus", "phone", 0.55),
    ("motorola", "phone", 0.45),
    ("asustek", "desktop", 0.35),
    ("dell", "laptop", 0.40),
    ("lenovo", "laptop", 0.40),
    ("intel", "desktop", 0.30),
    ("micro-star", "desktop", 0.45),
    ("gigabyte", "desktop", 0.45),
)

_HOSTNAME_RULES: tuple[tuple[re.Pattern[str], DeviceType, float, str], ...] = (
    (re.compile(r"(cam|ipcam|doorbell|nvr|cctv|ring|wyze|reolink)", re.I), "camera", 0.55, "camera keyword in hostname"),
    (re.compile(r"(smart[-_]?tv|\btv\b|roku|bravia|apple[-_]?tv|chromecast|fire[-_]?tv|shield)", re.I), "tv", 0.55, "TV keyword in hostname"),
    (re.compile(r"(printer|deskjet|laserjet|officejet|envy|epson|brother|canon)", re.I), "printer", 0.60, "printer keyword in hostname"),
    (re.compile(r"(iphone|ipad|galaxy|pixel|android|oneplus|phone)", re.I), "phone", 0.55, "mobile keyword in hostname"),
    (re.compile(r"(macbook|thinkpad|laptop|xps|surface|chromebook|elitebook)", re.I), "laptop", 0.60, "laptop keyword in hostname"),
    (re.compile(r"([-_]pc\b|\bdesktop\b|workstation|imac|gaming[-_]?pc)", re.I), "desktop", 0.55, "desktop/PC keyword in hostname"),
    (re.compile(r"(plug|outlet|switch|bulb|kasa|shelly|tasmota|esp[-_])", re.I), "smart_plug", 0.55, "smart-plug keyword in hostname"),
    (re.compile(r"(router|gateway|sbe1v1r|sax\d|unifi|orbi|eero|openwrt|pfsense|asuswrt)", re.I), "router", 0.65, "router model/keyword in hostname"),
    (re.compile(r"(sonos|homepod|echo|alexa|nest[-_]?mini|speaker)", re.I), "smart_speaker", 0.55, "smart speaker keyword in hostname"),
    (re.compile(r"(hue[-_]?bridge|homeassistant|hass|hub|zigbee|raspberrypi)", re.I), "iot_hub", 0.55, "IoT hub keyword in hostname"),
)

_MDNS_RULES: tuple[tuple[str, DeviceType, float], ...] = (
    ("_ipp._tcp", "printer", 0.70),
    ("_ipps._tcp", "printer", 0.70),
    ("_printer._tcp", "printer", 0.70),
    ("_rtsp._tcp", "camera", 0.65),
    ("_googlecast._tcp", "tv", 0.55),
    ("_airplay._tcp", "tv", 0.45),
    ("_spotify-connect._tcp", "smart_speaker", 0.55),
    ("_raop._tcp", "smart_speaker", 0.35),
    ("_esphomelib._tcp", "smart_plug", 0.55),
    ("_hap._tcp", "iot_hub", 0.40),
    ("_homekit._tcp", "iot_hub", 0.40),
    ("_matter._tcp", "iot_hub", 0.40),
    ("_smb._tcp", "desktop", 0.30),
)

_SSDP_RULES: tuple[tuple[str, DeviceType, float], ...] = (
    ("internetgatewaydevice", "router", 0.70),
    ("wanipconnection", "router", 0.60),
    ("dial-multiscreen", "tv", 0.60),
    ("smarttv", "tv", 0.60),
    ("roku", "tv", 0.65),
    ("sonos", "smart_speaker", 0.70),
    ("mediarenderer", "tv", 0.40),
    ("ipcamera", "camera", 0.65),
    ("printer", "printer", 0.55),
)

_HTTP_TITLE_RULES: tuple[tuple[re.Pattern[str], DeviceType, float], ...] = (
    (re.compile(r"(ip\s*camera|webcam|netcam|nvr|dvr|hikvision|reolink|amcrest)", re.I), "camera", 0.65),
    (re.compile(r"(router|gateway|openwrt|dd-wrt|pfsense|unifi|spectrum|netgear|asuswrt)", re.I), "router", 0.65),
    (re.compile(r"(printer|laserjet|deskjet|epson|brother|embedded web server)", re.I), "printer", 0.60),
    (re.compile(r"(tasmota|shelly|smart\s*plug|esp\s*home)", re.I), "smart_plug", 0.60),
    (re.compile(r"(home\s*assistant|philips\s*hue|zigbee2mqtt)", re.I), "iot_hub", 0.60),
)


@dataclass(frozen=True)
class FingerprintResult:
    """Device classification output with confidence score, reasons and software hints."""

    device_type: DeviceType
    confidence: float
    reasons: list[str] = field(default_factory=list)
    software_hints: list[UntrustedText] = field(default_factory=list)


def extract_software_hints(device: DeviceRecord) -> list[UntrustedText]:
    """Extract versioned server/firmware tokens from untrusted banners and SSDP headers."""
    found: list[UntrustedText] = []
    seen_values: set[str] = set()

    sources: list[tuple[str, str]] = []
    for port in device.open_ports:
        if port.banner is not None:
            sources.append((port.banner.value, port.banner.source))
    for ssdp in device.ssdp_info:
        sources.append((ssdp.value, "ssdp"))

    for text, source in sources:
        for match in _SOFTWARE_BANNER_PATTERN.finditer(text):
            token = match.group(1).strip()
            key = token.lower()
            if key in seen_values:
                continue
            seen_values.add(key)
            try:
                found.append(UntrustedText(value=token, source=source))
            except ValueError:
                continue

    return found


def classify_device(
    device: DeviceRecord,
    *,
    vendor: str | None = None,
    is_randomized_mac: bool = False,
) -> FingerprintResult:
    """Score evidence across all observations and return a typed classification."""
    scores: dict[DeviceType, float] = {}
    evidence_by_type: dict[DeviceType, list[str]] = {}

    def add_evidence(dtype: DeviceType, weight: float, reason: str) -> None:
        scores[dtype] = scores.get(dtype, 0.0) + weight
        evidence_by_type.setdefault(dtype, []).append(reason)

    # 1. MAC OUI vendor evidence
    if vendor:
        vendor_lower = vendor.lower()
        for pattern, dtype, weight in _VENDOR_RULES:
            if pattern in vendor_lower:
                add_evidence(dtype, weight, f"OUI vendor '{vendor}' suggests {dtype}")
                break

    # 2. Hostname evidence
    for host in device.hostnames:
        for regex, dtype, weight, desc in _HOSTNAME_RULES:
            if regex.search(host.value):
                add_evidence(dtype, weight, f"{desc} ('{host.value}')")

    # 3. mDNS service types
    for svc in device.mdns_services:
        svc_lower = svc.value.lower()
        for pattern, dtype, weight in _MDNS_RULES:
            if pattern in svc_lower:
                add_evidence(dtype, weight, f"mDNS service matches '{pattern}'")

    # 4. SSDP / UPnP headers
    for ssdp in device.ssdp_info:
        ssdp_lower = ssdp.value.lower()
        for pattern, dtype, weight in _SSDP_RULES:
            if pattern in ssdp_lower:
                add_evidence(dtype, weight, f"SSDP header matches '{pattern}'")

    # 5. Open ports and HTTP page titles
    open_port_nums = {p.port for p in device.open_ports}
    if 554 in open_port_nums:
        add_evidence("camera", 0.55, "RTSP port 554 open")
    if 1883 in open_port_nums:
        add_evidence("iot_hub", 0.45, "MQTT port 1883 open")
        add_evidence("smart_plug", 0.30, "MQTT port 1883 open")

    for port_obs in device.open_ports:
        if port_obs.http_title is not None:
            title_val = port_obs.http_title.value
            for regex, dtype, weight in _HTTP_TITLE_RULES:
                if regex.search(title_val):
                    add_evidence(dtype, weight, f"HTTP title matches {dtype} pattern")

    # 6. Gateway IP heuristic (.1 with web interface strongly indicates a home router)
    if device.ip.endswith(".1") and open_port_nums.intersection({80, 443, 8080, 8443}):
        add_evidence("router", 0.45, "Gateway IP (.1) exposes HTTP/HTTPS admin ports")

    software_hints = extract_software_hints(device)

    if not scores:
        fallback_reason = (
            "Locally administered (randomized) MAC with no identifying hostnames or services"
            if is_randomized_mac
            else "Insufficient identifying signals from OUI, hostnames, services or ports"
        )
        return FingerprintResult(
            device_type="unknown",
            confidence=0.0,
            reasons=[fallback_reason],
            software_hints=software_hints,
        )

    best_type, best_score = max(scores.items(), key=lambda item: (item[1], item[0]))
    if best_score < MIN_CLASSIFICATION_SCORE:
        return FingerprintResult(
            device_type="unknown",
            confidence=round(best_score, 2),
            reasons=["Weak evidence below classification threshold"],
            software_hints=software_hints,
        )

    confidence = round(min(best_score, 0.99), 2)
    return FingerprintResult(
        device_type=best_type,
        confidence=confidence,
        reasons=evidence_by_type.get(best_type, []),
        software_hints=software_hints,
    )
