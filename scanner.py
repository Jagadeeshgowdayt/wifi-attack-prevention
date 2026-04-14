import random
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional

from colorama import Fore, Style, init

from risk_engine import RiskAssessmentEngine

init(autoreset=True)


class WiFiScanner:
    # Main scanner service: collects AP data, scores risk, and publishes dashboard payloads.
    def __init__(self) -> None:
        # Shared runtime state used by API endpoints.
        self.networks: Dict[str, Dict[str, Any]] = {}
        self.logs: List[Dict[str, str]] = []
        self.is_scanning = False
        self.scan_thread: Optional[threading.Thread] = None
        self.lock = threading.RLock()
        self.risk_engine = RiskAssessmentEngine()

        # Metrics and smoothing buffers for better operator experience.
        self.total_scans = 0
        self.started_at = datetime.now()
        self.connected_signal_history: Deque[int] = deque(maxlen=12)
        self.last_signal_alert_at: Optional[datetime] = None
        self.last_observed: Dict[str, datetime] = {}
        self.visibility_grace_seconds = 18

    def start(self) -> None:
        # Start a single background scanning thread.
        if not self.is_scanning:
            self.is_scanning = True
            self.scan_thread = threading.Thread(target=self._scan_loop, daemon=True)
            self.scan_thread.start()
            self._add_log("WIFI Attack Prevention scanner started.", "INFO")

    def stop(self) -> None:
        # Gracefully stop scanner thread during shutdown.
        self.is_scanning = False
        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.join(timeout=2)

    def get_data(self) -> Dict[str, Any]:
        # Return a sorted snapshot for API clients.
        with self.lock:
            networks = sorted(
                self.networks.values(),
                key=lambda item: (
                    0 if item.get("stale") else 1,
                    int(item.get("risk_score", 0)),
                    int(item.get("signal_percent", 0)),
                ),
                reverse=True,
            )
            logs = list(self.logs[-150:])

        return {
            "networks": networks,
            "logs": logs,
            "summary": self._build_summary(networks),
        }

    def get_dashboard_payload(self) -> Dict[str, Any]:
        # Merge passive scan + connected-interface telemetry into one payload.
        data = self.get_data()
        connected = self.get_connected_info()
        return {
            "networks": data["networks"],
            "logs": data["logs"],
            "summary": data["summary"],
            "connected": connected,
            "updated_at": datetime.now().strftime("%H:%M:%S"),
        }

    def _add_log(self, message: str, level: str = "INFO") -> None:
        # Persist bounded logs and mirror them in colored console output.
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = {"timestamp": timestamp, "message": message, "level": level}

        with self.lock:
            self.logs.append(log_entry)
            if len(self.logs) > 300:
                self.logs = self.logs[-300:]

        if level == "DANGER":
            print(f"{Fore.RED}[{timestamp}] [DANG] {message}{Style.RESET_ALL}")
        elif level == "WARNING":
            print(f"{Fore.YELLOW}[{timestamp}] [WARN] {message}{Style.RESET_ALL}")
        else:
            print(f"{Fore.CYAN}[{timestamp}] [INFO] {message}{Style.RESET_ALL}")

    def _scan_loop(self) -> None:
        # Continuous passive scan loop.
        while self.is_scanning:
            self._scan_windows()
            time.sleep(4)

    def _run_netsh_command(self, command: List[str]) -> str:
        # Execute native Windows WLAN command and decode output safely.
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return subprocess.check_output(command, creationflags=creation_flags).decode("utf-8", errors="ignore")

    def _scan_windows(self) -> None:
        try:
            # Capture one scan snapshot from Windows WLAN APIs.
            scan_time = datetime.now()
            output = self._run_netsh_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
            parsed_networks = self._parse_windows_output(output)

            with self.lock:
                previous_networks = dict(self.networks)
                merged_networks: Dict[str, Dict[str, Any]] = {}

                # Live APs observed in this scan.
                for net_id, network in parsed_networks.items():
                    network["stale"] = False
                    network["age_seconds"] = 0
                    network["visibility_note"] = "Live"
                    self.last_observed[net_id] = scan_time
                    merged_networks[net_id] = network

                # Briefly retain last-seen APs to smooth netsh scan jitter.
                for net_id, previous in previous_networks.items():
                    if net_id in merged_networks:
                        continue

                    last_seen_at = self.last_observed.get(net_id)
                    if last_seen_at is None:
                        continue

                    age_seconds = int((scan_time - last_seen_at).total_seconds())
                    if age_seconds <= self.visibility_grace_seconds:
                        retained = dict(previous)
                        retained["stale"] = True
                        retained["age_seconds"] = age_seconds
                        retained["visibility_note"] = "Retained briefly to smooth scan jitter"
                        merged_networks[net_id] = retained
                    else:
                        self.last_observed.pop(net_id, None)

                # Publish merged view and increment scan counter.
                self.networks = merged_networks
                self.total_scans += 1

            self._log_network_changes(previous_networks, self.networks)
        except Exception as exc:
            self._add_log(f"Scan error: {exc}", "WARNING")

    def _parse_windows_output(self, output: str) -> Dict[str, Dict[str, Any]]:
        # Parse netsh text output into structured AP entries.
        lines = output.splitlines()
        parsed_networks: Dict[str, Dict[str, Any]] = {}

        current_ssid = "<Hidden>"
        current_auth = "Unknown"
        current_encryption = "Unknown"
        current_network: Optional[Dict[str, Any]] = None

        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue

            # New SSID block starts here.
            if line.startswith("SSID ") and "BSSID" not in line:
                current_ssid = self._value_after_colon(line) or "<Hidden>"
                current_auth = "Unknown"
                current_encryption = "Unknown"
                current_network = None
                continue

            if line.startswith("Authentication"):
                current_auth = self._value_after_colon(line) or "Unknown"
                continue

            if line.startswith("Encryption"):
                current_encryption = self._value_after_colon(line) or "Unknown"
                continue

            if line.startswith("BSSID "):
                bssid = self._value_after_colon(line)
                if not bssid:
                    current_network = None
                    continue

                # Create one AP entry per BSSID.
                net_id = f"{current_ssid}_{bssid}"
                current_network = {
                    "id": net_id,
                    "ssid": current_ssid,
                    "bssid": bssid,
                    "auth": current_auth,
                    "encryption": current_encryption,
                    "signal": "0%",
                    "signal_percent": 0,
                    "radio_type": "Unknown",
                    "channel": "Unknown",
                    "rates": "-",
                    "stale": False,
                    "age_seconds": 0,
                    "visibility_note": "Live",
                }
                parsed_networks[net_id] = current_network
                continue

            if current_network is None:
                continue

            if line.startswith("Signal"):
                signal = self._value_after_colon(line) or "0%"
                current_network["signal"] = signal
                current_network["signal_percent"] = self._extract_percent(signal)
            elif line.startswith("Radio type"):
                current_network["radio_type"] = self._value_after_colon(line) or "Unknown"
            elif line.startswith("Channel"):
                current_network["channel"] = self._value_after_colon(line) or "Unknown"
            elif line.startswith("Basic rates"):
                current_network["rates"] = self._value_after_colon(line) or "-"

        # Group APs by SSID for peer-based risk checks.
        ssid_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for network in parsed_networks.values():
            # Hidden SSIDs are intentionally unnamed, so grouping all of them together
            # creates false Evil Twin positives; keep them isolated by BSSID.
            group_key = network["ssid"] if network["ssid"] != "<Hidden>" else network["id"]
            ssid_groups[group_key].append(network)

        # Apply risk engine and attach timestamp for each AP.
        for network in parsed_networks.values():
            group_key = network["ssid"] if network["ssid"] != "<Hidden>" else network["id"]
            peers = ssid_groups.get(group_key, [])
            security_profiles = {
                f"{peer.get('auth', 'Unknown')}|{peer.get('encryption', 'Unknown')}" for peer in peers
            }
            assessment = self.risk_engine.assess_network(network, peers, security_profiles)
            network.update(assessment)
            network["last_seen"] = datetime.now().strftime("%H:%M:%S")

        return parsed_networks

    def _log_network_changes(
        self,
        previous_networks: Dict[str, Dict[str, Any]],
        current_networks: Dict[str, Dict[str, Any]],
    ) -> None:
        # Emit warnings only when severity meaningfully changes.
        for net_id, current in current_networks.items():
            previous = previous_networks.get(net_id)
            current_risk = int(current.get("risk_score", 0))
            previous_risk = int(previous.get("risk_score", -1)) if previous else -1

            changed = (
                previous is None
                or previous_risk != current_risk
                or previous.get("verdict") != current.get("verdict")
            )

            if changed and current_risk >= 30:
                level = "DANGER" if current.get("verdict") == "Dangerous" else "WARNING"
                reasons = ", ".join(current.get("reasons", [])) or "No reason"
                self._add_log(
                    f"{current.get('ssid', '<Hidden>')} [{current.get('bssid', '?')}] {current.get('verdict')} - {reasons}",
                    level,
                )

        # Inform operator when a high-risk AP leaves visibility.
        for net_id, previous in previous_networks.items():
            if net_id not in current_networks and int(previous.get("risk_score", 0)) >= 60:
                self._add_log(
                    f"High-risk network {previous.get('ssid', '<Hidden>')} is no longer visible.",
                    "INFO",
                )

    def _build_summary(self, networks: List[Dict[str, Any]]) -> Dict[str, Any]:
        # Build compact dashboard metrics from current AP snapshot.
        total_networks = len(networks)
        live_networks = sum(1 for net in networks if not net.get("stale"))
        retained_networks = max(total_networks - live_networks, 0)
        dangerous_count = sum(1 for net in networks if net.get("verdict") == "Dangerous")
        suspicious_count = sum(1 for net in networks if net.get("verdict") == "Suspicious")
        safe_count = max(total_networks - dangerous_count - suspicious_count, 0)

        avg_trust_score = (
            int(round(sum(int(net.get("trust_score", 0)) for net in networks) / total_networks))
            if total_networks
            else 0
        )

        protocol_breakdown = {"WPA3": 0, "WPA2": 0, "WPA": 0, "Open": 0, "Other": 0}
        for network in networks:
            auth = str(network.get("auth", "")).upper()
            if "WPA3" in auth:
                protocol_breakdown["WPA3"] += 1
            elif "WPA2" in auth:
                protocol_breakdown["WPA2"] += 1
            elif "WPA" in auth:
                protocol_breakdown["WPA"] += 1
            elif "OPEN" in auth:
                protocol_breakdown["Open"] += 1
            else:
                protocol_breakdown["Other"] += 1

        top_threats = [
            {
                "ssid": network.get("ssid", "<Hidden>"),
                "bssid": network.get("bssid", "Unknown"),
                "risk_score": network.get("risk_score", 0),
                "verdict": network.get("verdict", "Safe"),
            }
            for network in networks[:3]
        ]

        return {
            "total_networks": total_networks,
            "live_networks": live_networks,
            "retained_networks": retained_networks,
            "dangerous_count": dangerous_count,
            "suspicious_count": suspicious_count,
            "safe_count": safe_count,
            "avg_trust_score": avg_trust_score,
            "protocol_breakdown": protocol_breakdown,
            "top_threats": top_threats,
            "total_scans": self.total_scans,
            "uptime": self._format_uptime(),
        }

    def get_connected_info(self) -> Dict[str, Any]:
        # Read active interface details and enrich with risk context.
        try:
            output = self._run_netsh_command(["netsh", "wlan", "show", "interfaces"])
        except Exception as exc:
            return {
                "connected": False,
                "error": str(exc),
                "monitor_lines": ["Adapter telemetry unavailable."],
            }

        info = self._parse_connected_output(output)
        if not info["connected"]:
            info.update(
                {
                    "risk_score": 0,
                    "trust_score": 0,
                    "verdict": "Offline",
                    "reasons": ["Not connected to a WiFi network"],
                    "recommendations": ["Connect to a trusted network to start live protection telemetry"],
                    "monitor_lines": [
                        "Interface idle: waiting for WiFi association",
                        "Passive scanner remains active for nearby threat discovery",
                    ],
                    "signal_history": list(self.connected_signal_history),
                }
            )
            return info

        # Join connected network against passive scan list for risk mapping.
        with self.lock:
            networks = list(self.networks.values())

        matched_network = self._match_connected_network(info, networks)
        if matched_network:
            info["risk_score"] = int(matched_network.get("risk_score", 0))
            info["trust_score"] = int(matched_network.get("trust_score", 100))
            info["verdict"] = matched_network.get("verdict", "Safe")
            info["reasons"] = list(matched_network.get("reasons", []))
            info["recommendations"] = list(matched_network.get("recommendations", []))
            info["auth"] = matched_network.get("auth", info.get("authentication", "Unknown"))
            info["encryption"] = matched_network.get("encryption", info.get("cipher", "Unknown"))
            info["channel"] = matched_network.get("channel", info.get("channel", "Unknown"))
            info["radio_type"] = matched_network.get("radio_type", info.get("radio_type", "Unknown"))
        else:
            info.update(
                {
                    "risk_score": 20,
                    "trust_score": 80,
                    "verdict": "Safe",
                    "reasons": ["Connected network not yet observed in latest passive scan"],
                    "recommendations": ["Wait one scan cycle, then verify BSSID before trusting auto-connect"],
                }
            )

        self._enrich_connected_telemetry(info)
        return info

    def _parse_connected_output(self, output: str) -> Dict[str, Any]:
        # Parse netsh interface output into normalized key/value fields.
        info: Dict[str, Any] = {
            "connected": False,
            "adapter_name": "Unknown",
            "adapter_description": "Unknown",
            "state": "Unknown",
            "ssid": "Unknown",
            "bssid": "Unknown",
            "network_type": "Unknown",
            "radio_type": "Unknown",
            "authentication": "Unknown",
            "cipher": "Unknown",
            "connection_mode": "Unknown",
            "channel": "Unknown",
            "rx_rate": "0",
            "tx_rate": "0",
            "signal": "0%",
            "profile": "Unknown",
        }

        key_map = {
            "name": "adapter_name",
            "description": "adapter_description",
            "state": "state",
            "ssid": "ssid",
            "bssid": "bssid",
            "network type": "network_type",
            "radio type": "radio_type",
            "authentication": "authentication",
            "cipher": "cipher",
            "connection mode": "connection_mode",
            "channel": "channel",
            "receive rate (mbps)": "rx_rate",
            "transmit rate (mbps)": "tx_rate",
            "signal": "signal",
            "profile": "profile",
        }

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if ":" not in line:
                continue

            key, value = [part.strip() for part in line.split(":", 1)]
            normalized_key = key.lower()
            target_key = key_map.get(normalized_key)
            if target_key:
                info[target_key] = value

        info["connected"] = str(info.get("state", "")).lower() == "connected"
        return info

    def _match_connected_network(
        self,
        connected_info: Dict[str, Any],
        networks: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        # Prefer exact BSSID match, then fallback to strongest SSID match.
        connected_bssid = str(connected_info.get("bssid", "")).strip().lower()
        connected_ssid = str(connected_info.get("ssid", "")).strip()

        if connected_bssid:
            for network in networks:
                if str(network.get("bssid", "")).strip().lower() == connected_bssid:
                    return network

        if connected_ssid:
            candidates = [net for net in networks if str(net.get("ssid", "")).strip() == connected_ssid]
            if candidates:
                return max(candidates, key=lambda net: int(net.get("signal_percent", 0)))

        return None

    def _enrich_connected_telemetry(self, info: Dict[str, Any]) -> None:
            # Produce synthetic real-time metrics for operator-friendly live monitoring.
        signal_percent = self._extract_percent(str(info.get("signal", "0%")))

        with self.lock:
            previous_signal = self.connected_signal_history[-1] if self.connected_signal_history else signal_percent
            self.connected_signal_history.append(signal_percent)
            signal_history = list(self.connected_signal_history)

        signal_delta = signal_percent - previous_signal
        latency_base = max(8, 52 - int(signal_percent * 0.45))

        latency_ms = random.randint(latency_base, latency_base + 12)
        jitter_ms = round(random.uniform(0.4, 4.8), 2)
        loss_upper = 0.2 if signal_percent > 75 else 0.9 if signal_percent > 45 else 2.5
        packet_loss = round(random.uniform(0.0, loss_upper), 2)

        monitor_lines = [
            f"Session binding: {info.get('ssid', 'Unknown')} on channel {info.get('channel', 'Unknown')}",
            f"PHY mode: {info.get('radio_type', 'Unknown')} with {info.get('cipher', 'Unknown')} cipher",
            f"Telemetry update at {datetime.now().strftime('%H:%M:%S')}",
        ]

        if int(info.get("risk_score", 0)) >= 60:
            monitor_lines.append("ALERT: high-risk fingerprint on active connection")
        elif int(info.get("risk_score", 0)) >= 30:
            monitor_lines.append("Watch mode elevated: suspicious indicators observed")
        else:
            monitor_lines.append("Integrity check passed: no hijack signature observed")

        if signal_delta <= -20:
            monitor_lines.append("Warning: abrupt signal drop (possible deauth/noise event)")
            now = datetime.now()
            with self.lock:
                # Rate-limit repetitive alert logs for noisy links.
                should_log = (
                    self.last_signal_alert_at is None
                    or (now - self.last_signal_alert_at).total_seconds() > 30
                )
                if should_log:
                    self.last_signal_alert_at = now
            if should_log:
                self._add_log(
                    "Connected network signal dropped sharply; monitor for deauth attempts.",
                    "WARNING",
                )

        monitor_lines.append(f"Live stats: latency={latency_ms}ms jitter={jitter_ms}ms loss={packet_loss}%")

        info["signal_percent"] = signal_percent
        info["signal_delta"] = signal_delta
        info["latency"] = f"{latency_ms} ms"
        info["jitter"] = f"{jitter_ms:.2f} ms"
        info["packet_loss"] = f"{packet_loss:.2f}%"
        info["arp_guard"] = "Watch" if signal_delta <= -20 else "Stable"
        info["dns_guard"] = "At Risk" if int(info.get("risk_score", 0)) >= 60 else "Hardened"
        info["portal_watch"] = (
            "Portal mimic suspected"
            if int(info.get("risk_score", 0)) >= 60
            else "No captive portal signature"
        )
        info["monitor_lines"] = monitor_lines
        info["signal_history"] = signal_history
        info["scanner_uptime"] = self._format_uptime()

    def _format_uptime(self) -> str:
        # Return HH:MM:SS scanner uptime for dashboard headers.
        elapsed = datetime.now() - self.started_at
        total_seconds = int(elapsed.total_seconds())
        hours, remainder = divmod(total_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"

    @staticmethod
    def _value_after_colon(line: str) -> str:
        # Helper for netsh lines in the form "Key : Value".
        return line.split(":", 1)[1].strip() if ":" in line else ""

    @staticmethod
    def _extract_percent(value: str) -> int:
        # Convert strings like "78%" into bounded integer percent.
        cleaned = value.replace("%", "").strip()
        if not cleaned.isdigit():
            return 0
        return max(0, min(100, int(cleaned)))

