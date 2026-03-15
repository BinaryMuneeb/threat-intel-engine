"""
IMPROVED Threat Scoring Algorithm Module
Implements weighted scoring with better detection for real threats
VirusTotal (35%), AbuseIPDB (25%), AlienVault (40%)
"""

from typing import Dict, Optional

class ThreatScorer:
    """Calculate weighted threat scores and severity classification"""
    
    def __init__(self):
        # IMPROVED WEIGHTS: AlienVault gets highest weight (threat feeds most reliable)
        self.weights = {
            "virustotal": 0.35,   # 35%
            "abuseipdb": 0.25,    # 25%
            "alienvault": 0.40    # 40% (increased from 25%)
        }
        
        # Severity thresholds
        self.thresholds = {
            "CRITICAL": 76,  # 76-100
            "HIGH": 51,      # 51-75
            "MEDIUM": 26,    # 26-50
            "LOW": 0         # 0-25
        }
    
    def normalize_virustotal_score(self, vt_data: Optional[Dict]) -> int:
        """IMPROVED: Normalize VirusTotal data to 0-100 scale"""
        if not vt_data:
            return 0
        
        malicious = vt_data.get("malicious_count", 0)
        suspicious = vt_data.get("suspicious_count", 0)
        total = (
            vt_data.get("malicious_count", 0) +
            vt_data.get("harmless_count", 0) +
            vt_data.get("suspicious_count", 0) +
            vt_data.get("undetected_count", 0)
        )
        
        if total == 0:
            return 0
        
        # Calculate detection percentage
        detection_rate = (malicious / total) * 100
        
        # IMPROVED: More aggressive scoring
        if detection_rate >= 20:
            score = 90
        elif detection_rate >= 15:
            score = 80
        elif detection_rate >= 10:
            score = 70
        elif detection_rate >= 5:
            score = 60
        elif detection_rate > 0:
            score = 50
        else:
            score = 0
        
        # Add suspicious count
        if suspicious > 0:
            score = min(score + (suspicious * 3), 100)
        
        # Consider reputation
        reputation = vt_data.get("reputation", 0)
        if reputation < 0:
            score = min(score + abs(reputation) * 2, 100)
        
        return int(score)
    
    def normalize_abuseipdb_score(self, abuse_data: Optional[Dict]) -> int:
        """Normalize AbuseIPDB data to 0-100 scale"""
        if not abuse_data:
            return 0
        
        confidence = abuse_data.get("abuse_confidence_score", 0)
        
        if abuse_data.get("is_whitelisted", False):
            confidence = max(0, confidence - 50)
        
        total_reports = abuse_data.get("total_reports", 0)
        if total_reports > 10:
            confidence = min(confidence + 15, 100)
        elif total_reports > 5:
            confidence = min(confidence + 10, 100)
        elif total_reports > 0:
            confidence = min(confidence + 5, 100)
        
        return int(confidence)
    
    def normalize_alienvault_score(self, av_data: Optional[Dict]) -> int:
        """IMPROVED: Normalize AlienVault OTX data to 0-100 scale"""
        if not av_data:
            return 0
        
        pulse_count = av_data.get("pulse_count", 0)
        malware_families = len(av_data.get("malware_families", []))
        
        score = 0
        
        if pulse_count > 0:
            if pulse_count >= 50:
                score = 100
            elif pulse_count >= 30:
                score = 95
            elif pulse_count >= 20:
                score = 90
            elif pulse_count >= 10:
                score = 80
            elif pulse_count >= 5:
                score = 70
            elif pulse_count >= 2:
                score = 60
            else:
                score = 50
        
        if malware_families > 0:
            score = min(score + (malware_families * 10), 100)
        
        adversary = av_data.get("adversary", "")
        if adversary and adversary.strip():
            score = min(score + 20, 100)
        
        return int(score)
    
    def calculate_weighted_score(
        self,
        vt_data: Optional[Dict],
        abuse_data: Optional[Dict],
        av_data: Optional[Dict]
    ) -> Dict:
        """Calculate final weighted threat score"""
        
        vt_score = self.normalize_virustotal_score(vt_data)
        abuse_score = self.normalize_abuseipdb_score(abuse_data)
        av_score = self.normalize_alienvault_score(av_data)
        
        weighted_score = (
            (vt_score * self.weights["virustotal"]) +
            (abuse_score * self.weights["abuseipdb"]) +
            (av_score * self.weights["alienvault"])
        )
        
        final_score = int(weighted_score)
        severity = self.classify_severity(final_score)
        
        return {
            "threat_score": final_score,
            "severity": severity,
            "component_scores": {
                "virustotal": vt_score,
                "abuseipdb": abuse_score,
                "alienvault": av_score
            },
            "weights_used": self.weights
        }
    
    def classify_severity(self, score: int) -> str:
        """Classify threat severity based on score"""
        if score >= self.thresholds["CRITICAL"]:
            return "CRITICAL"
        elif score >= self.thresholds["HIGH"]:
            return "HIGH"
        elif score >= self.thresholds["MEDIUM"]:
            return "MEDIUM"
        else:
            return "LOW"
