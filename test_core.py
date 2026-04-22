"""Tests for ZeroTrace core functionality."""
import pytest
from zerotrace.models import (
    BrowserProfile, PrivacyReport, AuditFinding,
    AuditCategory, TestStatus, PrivacyRisk
)
from zerotrace.audits.fingerprint import FingerprintAuditor
from zerotrace.audits.scoring import compute_privacy_label, generate_recommendations
from zerotrace.engine import run_audit


# ── Model tests ───────────────────────────────────────────────────────────────

def test_audit_finding_is_issue():
    def make_finding(status):
        return AuditFinding(
            test_name="test", category=AuditCategory.FINGERPRINTING,
            status=status, risk=PrivacyRisk.LOW,
            title="Test", description="Test", technical_detail="",
            fix="Fix", fix_firefox="FF fix", fix_chrome="Chrome fix",
            score_impact=5,
        )
    assert make_finding(TestStatus.EXPOSED).is_issue is True
    assert make_finding(TestStatus.VULNERABLE).is_issue is True
    assert make_finding(TestStatus.PARTIAL).is_issue is True
    assert make_finding(TestStatus.PROTECTED).is_issue is False
    assert make_finding(TestStatus.UNKNOWN).is_issue is False


def test_privacy_report_score_decrements():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile)
    assert report.privacy_score == 100

    finding = AuditFinding(
        test_name="test", category=AuditCategory.FINGERPRINTING,
        status=TestStatus.EXPOSED, risk=PrivacyRisk.HIGH,
        title="Test", description="Test", technical_detail="",
        fix="Fix", fix_firefox="FF", fix_chrome="Chrome",
        score_impact=20,
    )
    report.add_finding(finding)
    assert report.privacy_score == 80
    assert report.issues_found == 1
    assert report.total_tests == 1


def test_privacy_report_score_minimum_zero():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile)
    for _ in range(20):
        finding = AuditFinding(
            test_name="test", category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED, risk=PrivacyRisk.CRITICAL,
            title="Big issue", description="", technical_detail="",
            fix="", fix_firefox="", fix_chrome="",
            score_impact=20,
        )
        report.add_finding(finding)
    assert report.privacy_score == 0


def test_browser_profile_defaults():
    p = BrowserProfile()
    assert p.screen_width == 0
    assert p.fonts_detected == []
    assert p.webrtc_ips == []
    assert p.battery_api is False


def test_privacy_report_serialization():
    profile = BrowserProfile(user_agent="TestBrowser", timezone="UTC")
    report = PrivacyReport(browser_profile=profile)
    data = report.to_dict()
    assert "meta" in data
    assert "privacy" in data
    assert "browser" in data
    assert "findings" in data


# ── Scoring tests ─────────────────────────────────────────────────────────────

def test_score_label_private():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile, privacy_score=90)
    assert compute_privacy_label(report) == "PRIVATE"


def test_score_label_exposed():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile, privacy_score=10)
    assert compute_privacy_label(report) == "EXPOSED"


def test_score_label_moderate():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile, privacy_score=50)
    assert compute_privacy_label(report) == "MODERATE"


# ── Fingerprint auditor tests ─────────────────────────────────────────────────

def test_auditor_runs_all_tests():
    profile = BrowserProfile()
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor.run_all()
    assert report.total_tests == 11  # 11 audit methods


def test_auditor_canvas_exposed():
    profile = BrowserProfile(canvas_hash="abc123def456")
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor._audit_canvas()
    canvas_finding = report.findings[0]
    assert canvas_finding.status == TestStatus.EXPOSED
    assert canvas_finding.score_impact == 15


def test_auditor_canvas_protected():
    profile = BrowserProfile(canvas_hash="protected")
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor._audit_canvas()
    canvas_finding = report.findings[0]
    assert canvas_finding.status == TestStatus.PROTECTED
    assert canvas_finding.score_impact == 0


def test_auditor_webrtc_leak_detected():
    profile = BrowserProfile(webrtc_ips=["192.168.1.1", "85.100.200.50"])
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor._audit_webrtc()
    webrtc_finding = report.findings[0]
    assert webrtc_finding.status == TestStatus.EXPOSED
    assert webrtc_finding.score_impact == 20


def test_auditor_webrtc_clean():
    profile = BrowserProfile(webrtc_ips=[])
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor._audit_webrtc()
    webrtc_finding = report.findings[0]
    assert webrtc_finding.status == TestStatus.PROTECTED
    assert webrtc_finding.score_impact == 0


def test_auditor_fonts_high_exposure():
    profile = BrowserProfile(fonts_detected=["Font" + str(i) for i in range(60)])
    report = PrivacyReport(browser_profile=profile)
    auditor = FingerprintAuditor(profile, report)
    auditor._audit_fonts()
    assert report.findings[0].status == TestStatus.EXPOSED


# ── Engine integration test ───────────────────────────────────────────────────

def test_engine_full_run():
    profile_data = {
        "user_agent": "TestBrowser/1.0",
        "canvas_hash": "abc123",
        "webgl_vendor": "TestGPU",
        "webgl_renderer": "TestRenderer",
        "screen_width": 1920,
        "screen_height": 1080,
        "hardware_concurrency": 4,
        "fonts_detected": ["Arial"] * 60,
        "webrtc_ips": [],
    }
    report = run_audit(profile_data)
    assert report.total_tests == 11
    assert report.privacy_score < 100
    assert report.privacy_label in ("PRIVATE", "HARDENED", "MODERATE", "VULNERABLE", "EXPOSED")
