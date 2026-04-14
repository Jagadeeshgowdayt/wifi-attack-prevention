from __future__ import annotations

from typing import Dict, List, Set


class RiskAssessmentEngine:
    """Scores WiFi networks and returns actionable security guidance."""

    def __init__(self) -> None:
        # Common lure-style words often used in public hotspot impersonation.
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
        # Start from zero and add risk points per detected condition.
        risk_score = 0
        reasons: List[str] = []

        # Normalize incoming network fields for rule checks.
        ssid = str(network.get("ssid", "")).strip()
        auth = str(network.get("auth", "Unknown"))
        encryption = str(network.get("encryption", "Unknown"))
        signal_percent = int(network.get("signal_percent", 0) or 0)

        auth_lower = auth.lower()
        enc_lower = encryption.lower()
        ssid_lower = ssid.lower()

        # High-risk baseline: open networks have no encryption.
        if auth_lower == "open" or enc_lower == "none":
            risk_score += 48
            self._append_reason(reasons, "Open network with no encryption")

        # WEP is outdated and can be cracked quickly.
        if "wep" in auth_lower or "wep" in enc_lower:
            risk_score += 42
            self._append_reason(reasons, "Legacy WEP encryption is breakable")

        # WPA (without WPA2/WPA3) is treated as legacy security.
        if "wpa" in auth_lower and "wpa2" not in auth_lower and "wpa3" not in auth_lower:
            risk_score += 20
            self._append_reason(reasons, "Legacy WPA mode detected")

        # TKIP is weaker than modern AES/CCMP suites.
        if "tkip" in enc_lower:
            risk_score += 24
            self._append_reason(reasons, "TKIP cipher detected; prefer AES/CCMP")

        # Hidden SSIDs can be legitimate, but still deserve extra scrutiny.
        if ssid in {"", "<Hidden>"}:
            risk_score += 18
            self._append_reason(reasons, "Hidden SSID beaconing")

        # Flag hotspot names that resemble common phishing/lure naming.
        if any(keyword in ssid_lower for keyword in self.suspicious_keywords):
            risk_score += 12
            self._append_reason(reasons, "SSID naming resembles hotspot lure patterns")

        # Multiple BSSIDs can be normal mesh behavior; keep this weight low.
        if len(ssid_peers) > 1:
            risk_score += 8
            self._append_reason(reasons, "Multiple BSSIDs detected for same SSID")

        # Security mismatch across same SSID is a strong Evil Twin indicator.
        if len(security_profiles) > 1:
            risk_score += 38
            self._append_reason(reasons, "Security mismatch for same SSID (possible Evil Twin)")

        # Strong, nearby open APs deserve extra caution.
        if signal_percent >= 90 and (auth_lower == "open" or enc_lower == "none"):
            risk_score += 10
            self._append_reason(reasons, "Strong nearby open hotspot")

        # Clamp score to [0, 100], then derive trust/verdict.
        risk_score = max(0, min(100, risk_score))
        trust_score = 100 - risk_score
        verdict = self._verdict_from_score(risk_score)

        # Convert risk reasons into plain-language operator actions.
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
        # Keep reasons unique to avoid noisy duplicate messages.
        if reason not in reasons:
            reasons.append(reason)

    @staticmethod
    def _verdict_from_score(risk_score: int) -> str:
        # Thresholds map numeric risk into UI-friendly severity labels.
        if risk_score >= 60:
            return "Dangerous"
        if risk_score >= 30:
            return "Suspicious"
        return "Safe"

    def _build_recommendations(self, reasons: List[str], verdict: str) -> List[str]:
        # Build action hints from triggered rules and overall severity.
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

        # Return a stable deduplicated list for consistent UI rendering.
        deduped: List[str] = []
        for item in recommendations:
            if item not in deduped:
                deduped.append(item)
        return deduped
