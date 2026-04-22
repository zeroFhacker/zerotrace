"""ZeroTrace — Privacy Score Engine"""
from __future__ import annotations
from zerotrace.models import PrivacyReport, PrivacyRisk


SCORE_LABELS = [
    (81, "PRIVATE"),
    (61, "HARDENED"),
    (41, "MODERATE"),
    (21, "VULNERABLE"),
    (0,  "EXPOSED"),
]


def compute_privacy_label(report: PrivacyReport) -> str:
    for threshold, label in SCORE_LABELS:
        if report.privacy_score >= threshold:
            return label
    return "EXPOSED"


def generate_recommendations(report: PrivacyReport) -> list[str]:
    recs = []
    issue_tests = [f.test_name for f in report.findings if f.is_issue]

    if "webrtc_leak" in issue_tests:
        recs.append("URGENT: Disable WebRTC immediately — your real IP is leaking even through VPNs")
    if "canvas_fingerprint" in issue_tests:
        recs.append("Enable privacy.resistFingerprinting in Firefox to block canvas fingerprinting")
    if "webgl_fingerprint" in issue_tests:
        recs.append("Disable WebGL or switch to Brave/Firefox with fingerprint protection")
    if "font_detection" in issue_tests:
        recs.append("Reduce installed fonts to system defaults only")
    if not recs:
        recs.append("Your browser has good privacy settings. Consider Tor Browser for maximum anonymity.")

    return recs
