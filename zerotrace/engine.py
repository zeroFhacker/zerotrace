"""ZeroTrace — Audit Engine"""
from __future__ import annotations
from datetime import datetime
from zerotrace.models import BrowserProfile, PrivacyReport
from zerotrace.audits.fingerprint import FingerprintAuditor
from zerotrace.audits.scoring import compute_privacy_label


def run_audit(profile_data: dict) -> PrivacyReport:
    """Run a full privacy audit from collected browser profile data."""
    profile = BrowserProfile(
        user_agent=profile_data.get("user_agent", ""),
        platform=profile_data.get("platform", ""),
        language=profile_data.get("language", ""),
        languages=profile_data.get("languages", []),
        screen_width=profile_data.get("screen_width", 0),
        screen_height=profile_data.get("screen_height", 0),
        color_depth=profile_data.get("color_depth", 0),
        timezone=profile_data.get("timezone", ""),
        timezone_offset=profile_data.get("timezone_offset", 0),
        do_not_track=profile_data.get("do_not_track"),
        cookies_enabled=profile_data.get("cookies_enabled", True),
        hardware_concurrency=profile_data.get("hardware_concurrency", 0),
        device_memory=profile_data.get("device_memory", 0.0),
        touch_points=profile_data.get("touch_points", 0),
        webgl_vendor=profile_data.get("webgl_vendor", ""),
        webgl_renderer=profile_data.get("webgl_renderer", ""),
        canvas_hash=profile_data.get("canvas_hash", ""),
        audio_hash=profile_data.get("audio_hash", ""),
        fonts_detected=profile_data.get("fonts_detected", []),
        webrtc_ips=profile_data.get("webrtc_ips", []),
        battery_api=profile_data.get("battery_api", False),
    )

    report = PrivacyReport(
        browser_profile=profile,
        scan_start=datetime.utcnow(),
    )

    auditor = FingerprintAuditor(profile, report)
    auditor.run_all()

    report.privacy_label = compute_privacy_label(report)
    report.scan_end = datetime.utcnow()

    return report
