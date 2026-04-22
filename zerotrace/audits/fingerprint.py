"""
ZeroTrace — Fingerprint Surface Auditor

Evaluates how unique and trackable a browser is.
Each method audits one fingerprinting vector and generates
an AuditFinding with plain-English explanation and fix.
"""
from __future__ import annotations
from zerotrace.models import (
    AuditFinding, AuditCategory, TestStatus,
    PrivacyRisk, BrowserProfile, PrivacyReport
)


class FingerprintAuditor:
    def __init__(self, profile: BrowserProfile, report: PrivacyReport):
        self.profile = profile
        self.report = report

    def run_all(self) -> None:
        self._audit_canvas()
        self._audit_webgl()
        self._audit_audio()
        self._audit_fonts()
        self._audit_screen()
        self._audit_timezone()
        self._audit_do_not_track()
        self._audit_hardware()
        self._audit_webrtc()
        self._audit_battery()
        self._audit_user_agent()

    def _audit_canvas(self) -> None:
        has_hash = bool(self.profile.canvas_hash and
                       self.profile.canvas_hash not in ("", "protected", "spoofed"))
        self.report.add_finding(AuditFinding(
            test_name="canvas_fingerprint",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if has_hash else TestStatus.PROTECTED,
            risk=PrivacyRisk.HIGH if has_hash else PrivacyRisk.SAFE,
            title="Canvas fingerprint is exposed" if has_hash else "Canvas fingerprint is protected",
            description=(
                "Your browser renders hidden canvas images that uniquely identify "
                "your GPU, fonts and rendering engine. This fingerprint is stable "
                "across sessions and cannot be blocked by clearing cookies or using incognito."
                if has_hash else
                "Your browser is spoofing or blocking canvas fingerprinting."
            ),
            technical_detail=f"Canvas hash: {self.profile.canvas_hash or 'not collected'}",
            fix="Use Firefox with privacy.resistFingerprinting enabled",
            fix_firefox="about:config → privacy.resistFingerprinting → true",
            fix_chrome="Install 'Canvas Blocker' extension from Chrome Web Store",
            score_impact=15 if has_hash else 0,
            data={"canvas_hash": self.profile.canvas_hash},
        ))

    def _audit_webgl(self) -> None:
        has_webgl = bool(self.profile.webgl_vendor or self.profile.webgl_renderer)
        self.report.add_finding(AuditFinding(
            test_name="webgl_fingerprint",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if has_webgl else TestStatus.PROTECTED,
            risk=PrivacyRisk.HIGH if has_webgl else PrivacyRisk.SAFE,
            title="WebGL exposes your GPU identity" if has_webgl else "WebGL fingerprint is protected",
            description=(
                f"GPU identified as: {self.profile.webgl_vendor} / {self.profile.webgl_renderer}. "
                f"This hardware signature identifies you even across different networks."
                if has_webgl else "WebGL vendor/renderer information is not exposed."
            ),
            technical_detail=f"Vendor: {self.profile.webgl_vendor}, Renderer: {self.profile.webgl_renderer}",
            fix="Disable WebGL or use Firefox with resistFingerprinting",
            fix_firefox="about:config → webgl.disabled → true",
            fix_chrome="Use Brave browser which spoofs WebGL by default",
            score_impact=12 if has_webgl else 0,
            data={"webgl_vendor": self.profile.webgl_vendor, "webgl_renderer": self.profile.webgl_renderer},
        ))

    def _audit_audio(self) -> None:
        has_audio = bool(self.profile.audio_hash and self.profile.audio_hash not in ("", "protected"))
        self.report.add_finding(AuditFinding(
            test_name="audio_fingerprint",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if has_audio else TestStatus.PROTECTED,
            risk=PrivacyRisk.MEDIUM if has_audio else PrivacyRisk.SAFE,
            title="Audio fingerprint is exposed" if has_audio else "Audio fingerprint is protected",
            description=(
                "Your browser's audio processing hardware creates a unique signature "
                "without playing any sound." if has_audio else
                "Audio fingerprinting is blocked or spoofed."
            ),
            technical_detail=f"Audio hash: {self.profile.audio_hash or 'not collected'}",
            fix="Use Firefox with privacy.resistFingerprinting",
            fix_firefox="about:config → privacy.resistFingerprinting → true",
            fix_chrome="Install 'AudioContext Fingerprint Defender' extension",
            score_impact=8 if has_audio else 0,
            data={"audio_hash": self.profile.audio_hash},
        ))

    def _audit_fonts(self) -> None:
        font_count = len(self.profile.fonts_detected)
        if font_count > 50:
            status, risk, impact = TestStatus.EXPOSED, PrivacyRisk.HIGH, 10
            title = f"Font detection exposed — {font_count} fonts detected"
        elif font_count > 10:
            status, risk, impact = TestStatus.PARTIAL, PrivacyRisk.MEDIUM, 5
            title = f"Partial font exposure — {font_count} fonts detected"
        else:
            status, risk, impact = TestStatus.PROTECTED, PrivacyRisk.SAFE, 0
            title = "Font detection is limited"
        self.report.add_finding(AuditFinding(
            test_name="font_detection",
            category=AuditCategory.FINGERPRINTING,
            status=status, risk=risk,
            title=title,
            description=f"The unique combination of {font_count} fonts on your system identifies your computer.",
            technical_detail=f"Fonts detected: {font_count}",
            fix="Use Firefox with resistFingerprinting to report only system fonts",
            fix_firefox="about:config → privacy.resistFingerprinting → true",
            fix_chrome="Remove custom fonts — use only system defaults",
            score_impact=impact,
            data={"font_count": font_count, "fonts": self.profile.fonts_detected[:20]},
        ))

    def _audit_screen(self) -> None:
        common = [(1920,1080),(1366,768),(1280,800),(2560,1440),(1440,900),(1536,864)]
        has_screen = self.profile.screen_width > 0
        is_common = (self.profile.screen_width, self.profile.screen_height) in common
        if has_screen and not is_common:
            status, risk, impact = TestStatus.VULNERABLE, PrivacyRisk.MEDIUM, 5
        elif has_screen:
            status, risk, impact = TestStatus.PARTIAL, PrivacyRisk.LOW, 2
        else:
            status, risk, impact = TestStatus.UNKNOWN, PrivacyRisk.LOW, 0
        self.report.add_finding(AuditFinding(
            test_name="screen_resolution",
            category=AuditCategory.FINGERPRINTING,
            status=status, risk=risk,
            title=f"Screen resolution: {self.profile.screen_width}x{self.profile.screen_height}",
            description="Your screen resolution contributes to your browser fingerprint.",
            technical_detail=f"{self.profile.screen_width}x{self.profile.screen_height} @ {self.profile.color_depth}bit",
            fix="Firefox with resistFingerprinting reports a standard resolution",
            fix_firefox="about:config → privacy.resistFingerprinting → true",
            fix_chrome="Use a standard resolution like 1920x1080",
            score_impact=impact,
            data={"width": self.profile.screen_width, "height": self.profile.screen_height},
        ))

    def _audit_timezone(self) -> None:
        has_tz = bool(self.profile.timezone)
        self.report.add_finding(AuditFinding(
            test_name="timezone",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if has_tz else TestStatus.UNKNOWN,
            risk=PrivacyRisk.LOW if has_tz else PrivacyRisk.SAFE,
            title=f"Timezone exposed: {self.profile.timezone}" if has_tz else "Timezone not detected",
            description="Your timezone combined with language reveals your approximate location.",
            technical_detail=f"Timezone: {self.profile.timezone}",
            fix="Use a VPN or Tor Browser to mask your timezone",
            fix_firefox="about:config → privacy.resistFingerprinting → true (reports UTC)",
            fix_chrome="Use a VPN — Chrome has no built-in timezone spoofing",
            score_impact=3 if has_tz else 0,
            data={"timezone": self.profile.timezone},
        ))

    def _audit_do_not_track(self) -> None:
        dnt = self.profile.do_not_track
        self.report.add_finding(AuditFinding(
            test_name="do_not_track",
            category=AuditCategory.TRACKING,
            status=TestStatus.PROTECTED if dnt else TestStatus.EXPOSED,
            risk=PrivacyRisk.LOW,
            title="Do Not Track is enabled" if dnt else "Do Not Track is disabled",
            description="DNT asks websites not to track you. Most ignore it but it signals your intent.",
            technical_detail=f"DNT value: {dnt}",
            fix="Focus on uBlock Origin rather than DNT for real tracker blocking",
            fix_firefox="Settings → Privacy → Enable Do Not Track",
            fix_chrome="Settings → Privacy → Send Do Not Track request",
            score_impact=0,
            data={"dnt": dnt},
        ))

    def _audit_hardware(self) -> None:
        has_hw = self.profile.hardware_concurrency > 0
        self.report.add_finding(AuditFinding(
            test_name="hardware_info",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if has_hw else TestStatus.UNKNOWN,
            risk=PrivacyRisk.MEDIUM if has_hw else PrivacyRisk.SAFE,
            title=f"Hardware exposed: {self.profile.hardware_concurrency} CPU cores, {self.profile.device_memory}GB RAM",
            description="Your CPU core count and RAM help narrow down your exact device model.",
            technical_detail=f"Cores: {self.profile.hardware_concurrency}, Memory: {self.profile.device_memory}GB",
            fix="Firefox with resistFingerprinting reports spoofed hardware values",
            fix_firefox="about:config → privacy.resistFingerprinting → true",
            fix_chrome="Use Brave which spoofs hardware concurrency",
            score_impact=5 if has_hw else 0,
            data={"cpu_cores": self.profile.hardware_concurrency, "device_memory": self.profile.device_memory},
        ))

    def _audit_webrtc(self) -> None:
        ips = self.profile.webrtc_ips
        has_leak = len(ips) > 0
        public_ips = [ip for ip in ips if not ip.startswith(("192.168.","10.","172."))]
        self.report.add_finding(AuditFinding(
            test_name="webrtc_leak",
            category=AuditCategory.IP_LEAK,
            status=TestStatus.EXPOSED if has_leak else TestStatus.PROTECTED,
            risk=PrivacyRisk.CRITICAL if public_ips else (PrivacyRisk.HIGH if has_leak else PrivacyRisk.SAFE),
            title=f"WebRTC IP LEAK — {len(ips)} IP(s) exposed" if has_leak else "WebRTC leak — not detected",
            description=(
                f"Your real IP addresses are leaking via WebRTC: {', '.join(ips[:5])}. "
                f"This bypasses VPNs." if has_leak else "No IP leak detected via WebRTC."
            ),
            technical_detail=f"IPs: {ips or 'none'}",
            fix="Disable WebRTC in your browser immediately",
            fix_firefox="about:config → media.peerconnection.enabled → false",
            fix_chrome="Install 'WebRTC Leak Prevent' or enable WebRTC blocking in uBlock Origin",
            score_impact=20 if has_leak else 0,
            data={"webrtc_ips": ips},
        ))

    def _audit_battery(self) -> None:
        self.report.add_finding(AuditFinding(
            test_name="battery_api",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.EXPOSED if self.profile.battery_api else TestStatus.PROTECTED,
            risk=PrivacyRisk.LOW if self.profile.battery_api else PrivacyRisk.SAFE,
            title="Battery API accessible" if self.profile.battery_api else "Battery API blocked",
            description="Battery level and charging status can be used to track users across sites.",
            technical_detail=f"Battery API: {self.profile.battery_api}",
            fix="Most modern browsers have deprecated this API",
            fix_firefox="about:config → dom.battery.enabled → false",
            fix_chrome="Disabled in Chrome since 2017",
            score_impact=3 if self.profile.battery_api else 0,
            data={"battery_api": self.profile.battery_api},
        ))

    def _audit_user_agent(self) -> None:
        ua = self.profile.user_agent
        is_generic = not ua or len(ua) < 10
        self.report.add_finding(AuditFinding(
            test_name="user_agent",
            category=AuditCategory.FINGERPRINTING,
            status=TestStatus.PARTIAL if not is_generic else TestStatus.PROTECTED,
            risk=PrivacyRisk.LOW,
            title=f"User agent exposed" if not is_generic else "User agent not collected",
            description="Your browser version and OS are sent with every web request.",
            technical_detail=f"UA: {ua[:100] if ua else 'not collected'}",
            fix="Use a common browser version or Firefox with resistFingerprinting",
            fix_firefox="privacy.resistFingerprinting reports a generic Firefox UA",
            fix_chrome="Use the most common Chrome version for your OS",
            score_impact=2 if not is_generic else 0,
            data={"user_agent": ua},
        ))
