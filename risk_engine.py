from __future__ import annotations

from typing import Dict, List, Set


class RiskAssessmentEngine:
    """Scores WiFi networks and returns actionable security guidance."""

    def __init__(self) -> None:
        self.suspicious_keywords = {
            "free",
            "public",
            "airport",
            "hotel",
            "wifi",
            "guest",
            "open",
            "login",
            "internet",
        }

    def assess_network(
        self,
        network: Dict[str, object],
        ssid_peers: List[Dict[str, object]],
        security_profiles: Set[str],
    ) -> Dict[str, object]:
        risk_score = 0
        reasons: List[str] = []

        ssid = str(network.get("ssid", "")).strip()
        auth = str(network.get("auth", "Unknown"))
        encryption = str(network.get("encryption", "Unknown"))
        signal_percent = int(network.get("signal_percent", 0) or 0)

        auth_lower = auth.lower()
        enc_lower = encryption.lower()
        ssid_lower = ssid.lower()

        if auth_lower == "open" or enc_lower == "none":
            risk_score += 48
            self._append_reason(reasons, "Open network with no encryption")

        if "wep" in auth_lower or "wep" in enc_lower:
            risk_score += 42
            self._append_reason(reasons, "Legacy WEP encryption is breakable")

        if "wpa" in auth_lower and "wpa2" not in auth_lower and "wpa3" not in auth_lower:
            risk_score += 20
            self._append_reason(reasons, "Legacy WPA mode detected")

        if "tkip" in enc_lower:
            risk_score += 24
            self._append_reason(reasons, "TKIP cipher detected; prefer AES/CCMP")

        if ssid in {"", "<Hidden>"}:
            risk_score += 18
            self._append_reason(reasons, "Hidden SSID beaconing")

        if any(keyword in ssid_lower for keyword in self.suspicious_keywords):
            risk_score += 12
            self._append_reason(reasons, "SSID naming resembles hotspot lure patterns")

        if len(ssid_peers) > 1:
            risk_score += 8
            self._append_reason(reasons, "Multiple BSSIDs detected for same SSID")

        if len(security_profiles) > 1:
            risk_score += 38
            self._append_reason(reasons, "Security mismatch for same SSID (possible Evil Twin)")

        if signal_percent >= 90 and (auth_lower == "open" or enc_lower == "none"):
            risk_score += 10
            self._append_reason(reasons, "Strong nearby open hotspot")

        risk_score = max(0, min(100, risk_score))
        trust_score = 100 - risk_score
        verdict = self._verdict_from_score(risk_score)

        recommendations = self._build_recommendations(reasons, verdict)

        return {
            "risk_score": risk_score,
            "trust_score": trust_score,
            "verdict": verdict,
            "reasons": reasons,
            "recommendations": recommendations,
        }

    @staticmethod
    def _append_reason(reasons: List[str], reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    @staticmethod
    def _verdict_from_score(risk_score: int) -> str:
        if risk_score >= 60:
            return "Dangerous"
        if risk_score >= 30:
            return "Suspicious"
        return "Safe"

    def _build_recommendations(self, reasons: List[str], verdict: str) -> List[str]:
        recommendations: List[str] = []

        for reason in reasons:
            if "Open network" in reason:
                recommendations.append("Avoid logins on this network without a trusted VPN")
            if "WEP" in reason:
                recommendations.append("Do not use this network for sensitive traffic")
            if "Security mismatch" in reason:
                recommendations.append("Verify router BSSID before connecting; possible Evil Twin")
            if "hotspot lure" in reason:
                recommendations.append("Confirm hotspot name with venue staff before joining")
            if "TKIP" in reason:
                recommendations.append("Prefer WPA2/WPA3 with AES/CCMP only")

        if verdict == "Dangerous":
            recommendations.append("Block auto-connect and isolate this network from trusted devices")
        elif verdict == "Suspicious":
            recommendations.append("Connect only if required and monitor certificate prompts")
        else:
            recommendations.append("Network profile appears healthy; continue passive monitoring")

        deduped: List[str] = []
        for item in recommendations:
            if item not in deduped:
                deduped.append(item)
        return deduped
