"""ZeroTrace — Core Data Models"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
import json


class PrivacyRisk(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SAFE = "safe"


class TestStatus(str, Enum):
    EXPOSED = "exposed"
    VULNERABLE = "vulnerable"
    PARTIAL = "partial"
    PROTECTED = "protected"
    UNKNOWN = "unknown"


class AuditCategory(str, Enum):
    FINGERPRINTING = "fingerprinting"
    IP_LEAK = "ip_leak"
    TRACKING = "tracking"
    HEADERS = "headers"
    DNS = "dns"
    COOKIES = "cookies"


@dataclass
class AuditFinding:
    """A single privacy audit finding."""
    test_name: str
    category: AuditCategory
    status: TestStatus
    risk: PrivacyRisk
    title: str
    description: str
    technical_detail: str
    fix: str
    fix_firefox: str
    fix_chrome: str
    score_impact: int
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

    @property
    def is_issue(self) -> bool:
        return self.status in (TestStatus.EXPOSED, TestStatus.VULNERABLE, TestStatus.PARTIAL)

    def to_dict(self) -> dict:
        return {
            "test_name": self.test_name,
            "category": self.category.value,
            "status": self.status.value,
            "risk": self.risk.value,
            "title": self.title,
            "description": self.description,
            "fix": self.fix,
            "fix_firefox": self.fix_firefox,
            "fix_chrome": self.fix_chrome,
            "score_impact": self.score_impact,
            "data": self.data,
        }


@dataclass
class BrowserProfile:
    """Collected browser environment data."""
    user_agent: str = ""
    platform: str = ""
    language: str = ""
    languages: list[str] = field(default_factory=list)
    screen_width: int = 0
    screen_height: int = 0
    color_depth: int = 0
    timezone: str = ""
    timezone_offset: int = 0
    do_not_track: Optional[bool] = None
    cookies_enabled: bool = True
    hardware_concurrency: int = 0
    device_memory: float = 0.0
    touch_points: int = 0
    webgl_vendor: str = ""
    webgl_renderer: str = ""
    canvas_hash: str = ""
    audio_hash: str = ""
    fonts_detected: list[str] = field(default_factory=list)
    webrtc_ips: list[str] = field(default_factory=list)
    battery_api: bool = False

    def to_dict(self) -> dict:
        return {
            "user_agent": self.user_agent,
            "platform": self.platform,
            "language": self.language,
            "screen": f"{self.screen_width}x{self.screen_height}",
            "color_depth": self.color_depth,
            "timezone": self.timezone,
            "do_not_track": self.do_not_track,
            "hardware_concurrency": self.hardware_concurrency,
            "device_memory": self.device_memory,
            "webgl_vendor": self.webgl_vendor,
            "webgl_renderer": self.webgl_renderer,
            "canvas_hash": self.canvas_hash,
            "fonts_count": len(self.fonts_detected),
            "webrtc_ips": self.webrtc_ips,
        }


@dataclass
class PrivacyReport:
    """Full output of a ZeroTrace privacy audit."""
    browser_profile: BrowserProfile
    findings: list[AuditFinding] = field(default_factory=list)
    privacy_score: int = 100
    privacy_label: str = "UNKNOWN"
    total_tests: int = 0
    issues_found: int = 0
    scan_start: datetime = field(default_factory=datetime.utcnow)
    scan_end: Optional[datetime] = None

    def add_finding(self, finding: AuditFinding) -> None:
        self.findings.append(finding)
        self.total_tests += 1
        if finding.is_issue:
            self.issues_found += 1
            self.privacy_score = max(0, self.privacy_score - finding.score_impact)

    def findings_by_risk(self, risk: PrivacyRisk) -> list[AuditFinding]:
        return [f for f in self.findings if f.risk == risk]

    def to_dict(self) -> dict:
        return {
            "meta": {
                "scan_start": self.scan_start.isoformat(),
                "scan_end": self.scan_end.isoformat() if self.scan_end else None,
                "zerotrace_version": "1.0.0",
            },
            "privacy": {
                "score": self.privacy_score,
                "label": self.privacy_label,
                "total_tests": self.total_tests,
                "issues_found": self.issues_found,
            },
            "browser": self.browser_profile.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
