# WIFI Attack Prevention

WIFI Attack Prevention is a real-time WiFi security intelligence dashboard built with Flask for Windows environments.
It passively scans nearby access points, assigns risk and trust scores, and visualizes suspicious wireless behavior in a premium SOC-style interface.

## Core Capabilities

- Real-time passive scan of nearby WiFi networks using `netsh wlan show networks mode=bssid`
- Advanced risk scoring (0-100) with trust score and verdict labels
- Detection-focused heuristics for:
  - Evil Twin style security mismatches on duplicate SSIDs
  - Open and weakly secured networks
  - Hidden SSID and hotspot lure naming patterns
  - Legacy security modes (WEP, legacy WPA, TKIP)
- Connected WiFi intelligence panel with live telemetry
- Live monitor stream with anomaly hints (including abrupt signal-drop warnings)
- Protocol breakdown analytics and searchable/filterable threat radar
- Security event log with severity levels for console and web dashboard

## Tech Stack

- Python 3.11+
- Flask
- Colorama (console colorized alerts)
- Vanilla JS + modern CSS (no frontend framework)

## Project Structure

- `app.py`: Flask app and API routes
- `scanner.py`: WiFi scanning, parsing, telemetry, summaries
- `risk_engine.py`: modular risk and recommendation engine
- `templates/index.html`: dashboard layout
- `static/style.css`: premium cyber-security UI styles
- `static/script.js`: live frontend rendering and filtering

## Quick Start

1. Install dependencies:

```bash
pip install -r requirements.txt
```

2. Run the app:

```bash
python app.py
```

3. Open:

```text
http://127.0.0.1:5000
```

## Notes

- This project is built for Windows because it relies on native `netsh` commands.
- The scanner is passive and heuristic-based; it is not a packet sniffer.
- Risk scores are advisory and designed to help prioritize investigation.

## Next Hardening Ideas

- Export scan snapshots (JSON/CSV) for forensics
- Add baseline learning per SSID/BSSID over time
- Integrate optional alert webhooks (Slack/Email)
- Add signed-report generation for audit workflows
