# ZeroTrace 🕵️

> **A browser privacy toolkit that shows exactly how trackable you are — and then helps you disappear.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Built by zeroFhacker](https://img.shields.io/badge/Built%20by-zeroFhacker-red?style=flat-square)](https://github.com/zeroFhacker)

---

## What Is This Tool?

Every time you visit a website, that website learns more about you than you think. Not just your IP address — it learns the exact fonts installed on your computer, the size of your screen, your time zone, the graphics card in your machine, the battery level of your laptop, and hundreds of other details.

These details are combined into a **fingerprint** — a unique signature that identifies you across every website you visit, even if you use incognito mode, even if you clear your cookies, even if you use a VPN.

This is called **browser fingerprinting** and it is the most advanced tracking technology in existence today. Blocking cookies does nothing against it. Most people have no idea it is happening.

**ZeroTrace shows you exactly how unique and trackable your browser is — then gives you tools to harden it.**

---

## What Does It Do?

ZeroTrace has two parts:

### Part 1 — Privacy Auditor (Python tool)
Analyses your browser configuration and scores your privacy posture:

| What It Checks | Why It Matters |
|---------------|----------------|
| Canvas fingerprint | Websites draw invisible images to identify your GPU and fonts |
| WebGL fingerprint | Your graphics card has a unique signature |
| Audio fingerprint | Your audio hardware processes sound in a unique way |
| Font detection | The exact fonts on your system identify you |
| Screen & window size | Resolution and window dimensions narrow down your identity |
| Timezone & language | Combined with other signals, pinpoints your location |
| WebRTC leak | Can reveal your real IP even behind a VPN |
| Do Not Track | Whether your browser sends privacy signals |
| Cookie behaviour | Third-party cookie settings |
| Navigator properties | Browser version, OS, hardware concurrency |

### Part 2 — Hardening Guide
Step-by-step instructions to reduce your fingerprint surface for every major browser.

---

## Who Is This For?

- **Privacy-conscious individuals** who want to understand how they are tracked
- **Security researchers** studying browser fingerprinting techniques
- **Penetration testers** testing web application tracking
- **Journalists and activists** who need operational security
- **Developers** building privacy-respecting web applications
- **Students** learning about web security and privacy

---

## Before You Start — What You Need

### Check 1 — Python
Open Terminal (Mac/Linux) or Command Prompt (Windows):
```
python3 --version
```
You need version 3.10 or higher.

**If not installed:**
- Mac/Windows: [python.org/downloads](https://python.org/downloads)
- Linux: `sudo apt install python3`

### Check 2 — Git
```
git --version
```
**If not installed:**
- Mac: `xcode-select --install`
- Windows: [git-scm.com/downloads](https://git-scm.com/downloads)
- Linux: `sudo apt install git`

---

## Installation — Step by Step

### Step 1 — Download ZeroTrace
```bash
git clone https://github.com/zeroFhacker/zerotrace.git
```

### Step 2 — Enter the folder
```bash
cd zerotrace
```

### Step 3 — Create a virtual environment
```bash
python3 -m venv venv
```

### Step 4 — Activate the virtual environment

**Mac / Linux:**
```bash
source venv/bin/activate
```

**Windows:**
```bash
venv\Scripts\activate
```

Your prompt will show `(venv)` when it is active.

> ⚠️ Every time you open a new Terminal to use ZeroTrace, repeat Step 4.

### Step 5 — Install dependencies
```bash
pip install -r requirements.txt
```

---

## Using ZeroTrace

### Run a full privacy audit
```bash
PYTHONPATH=. python -m zerotrace.cli audit
```

This opens a local web page in your browser, runs all fingerprinting tests, and gives you a privacy score with detailed explanations.

### Check a specific browser data point
```bash
PYTHONPATH=. python -m zerotrace.cli check --test webrtc
PYTHONPATH=. python -m zerotrace.cli check --test canvas
PYTHONPATH=. python -m zerotrace.cli check --test fonts
```

### Generate a full privacy report
```bash
PYTHONPATH=. python -m zerotrace.cli audit --output report.html
```
Saves a full HTML report you can open in any browser.

### Check if your VPN is leaking your real IP
```bash
PYTHONPATH=. python -m zerotrace.cli check --test webrtc
```

---

## Understanding Your Privacy Score

ZeroTrace gives your browser a score from 0 to 100:

| Score | Label | What It Means |
|-------|-------|---------------|
| 0–20 | EXPOSED | Highly trackable — unique across millions of users |
| 21–40 | VULNERABLE | Easily identifiable — significant fingerprint surface |
| 41–60 | MODERATE | Some protections in place but still trackable |
| 61–80 | HARDENED | Good privacy posture — harder to fingerprint |
| 81–100 | PRIVATE | Strong privacy — blends into the crowd |

### What Each Test Means In Plain English

**Canvas Fingerprint**
Websites draw an invisible picture in your browser. Because every computer's fonts, graphics drivers and anti-aliasing settings are slightly different, the picture looks slightly different on every computer. This difference is your canvas fingerprint — unique to you.
→ Fix: Use Firefox with `privacy.resistFingerprinting = true`

**WebGL Fingerprint**
Your graphics card has unique characteristics in how it renders 3D graphics. Websites can extract this silently.
→ Fix: Disable WebGL in browser settings or use a privacy-hardened browser

**WebRTC IP Leak**
WebRTC is a technology for video calls. Even when you use a VPN, WebRTC can expose your real local and public IP address to any website that asks for it.
→ Fix: Disable WebRTC in Firefox (`media.peerconnection.enabled = false`) or use uBlock Origin

**Audio Fingerprint**
Your browser processes audio through your hardware. Tiny differences in how your machine handles audio math create a unique signature.
→ Fix: Firefox with `privacy.resistFingerprinting` blocks this

**Font Detection**
Websites can test which fonts are installed on your computer by measuring how text renders. The specific combination of fonts you have installed is often unique.
→ Fix: Limit installed fonts and use `privacy.resistFingerprinting`

---

## Browser Hardening Guide

### Firefox (Most Recommended for Privacy)

Open Firefox, type `about:config` in the address bar, click Accept, then change these settings:

```
privacy.resistFingerprinting          → true   (blocks canvas, audio, font fingerprinting)
media.peerconnection.enabled          → false  (blocks WebRTC IP leak)
geo.enabled                           → false  (disables geolocation)
network.cookie.cookieBehavior         → 1      (block third-party cookies)
privacy.firstparty.isolate            → true   (isolates cookies per site)
webgl.disabled                        → true   (disables WebGL fingerprinting)
dom.battery.enabled                   → false  (hides battery level)
device.sensors.enabled                → false  (hides device sensors)
```

### Chrome / Brave

Chrome has limited built-in privacy controls. Use these extensions:

| Extension | What It Does |
|-----------|-------------|
| uBlock Origin | Blocks trackers and ads |
| Canvas Blocker | Randomizes canvas fingerprint |
| Privacy Badger | Learns and blocks invisible trackers |

Brave browser has most of these protections built in — it is the recommended Chromium-based browser for privacy.

### Additional Steps For All Browsers

1. **Use a VPN** — hides your IP address from websites
2. **Disable JavaScript** for sensitive browsing (breaks many sites but maximises privacy)
3. **Use Tor Browser** for maximum anonymity (uses the Tor network to route traffic)
4. **Clear cookies regularly** — or use Firefox containers to isolate sites

---

## Running the Tests

Verify ZeroTrace is working:
```bash
pip install pytest
PYTHONPATH=. pytest tests/test_core.py -v
```

You should see all tests marked `PASSED`.

---

## Project Structure

```
zerotrace/
├── zerotrace/
│   ├── cli.py                  # Command line interface
│   ├── engine.py               # Audit orchestrator
│   ├── models.py               # Data models
│   ├── scanners/
│   │   ├── webrtc_scanner.py   # WebRTC IP leak detector
│   │   ├── header_scanner.py   # HTTP security header auditor
│   │   └── dns_leak.py         # DNS leak detector
│   ├── audits/
│   │   ├── fingerprint.py      # Fingerprint surface calculator
│   │   └── scoring.py          # Privacy score engine
│   └── reporters/
│       ├── html_reporter.py    # Interactive HTML report
│       └── json_reporter.py
├── extension/                  # Browser extension source
│   └── src/
│       ├── content.js          # Fingerprint spoofing logic
│       └── popup.html          # Extension UI
├── tests/
└── requirements.txt
```

---

## Legal

ZeroTrace is an educational and personal privacy tool. It is designed to help you understand and protect your own browser privacy. Do not use it to track or identify other people.

MIT License — see [LICENSE](LICENSE)

---

## Built by zeroFhacker

Part of the open-source security toolkit at [github.com/zeroFhacker](https://github.com/zeroFhacker)

Also check out:
- [GhostRecon](https://github.com/zeroFhacker/ghostrecon) — Passive OSINT harvester
- [PromptFuzz](https://github.com/zeroFhacker/promptfuzz) — LLM red-team framework
- [VaultSentry](https://github.com/zeroFhacker/vaultsentry) — Secrets leakage scanner
