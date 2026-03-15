"""
VirusTotal API Integration Module
"""

import requests
import time
from typing import Dict, Optional

class VirusTotalClient:
    """Client for VirusTotal API v3"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json"
        }
        self.rate_limit_delay = 15  # 4 requests per minute = 15 seconds between requests
        
    def _make_request(self, endpoint: str) -> Optional[Dict]:
        """Make API request with error handling"""
        url = f"{self.base_url}/{endpoint}"
        
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                print(f"[INFO] Resource not found in VirusTotal: {endpoint}")
                return None
            elif response.status_code == 429:
                print(f"[WARNING] Rate limit hit for VirusTotal")
                time.sleep(60)  # Wait 1 minute
                return None
            else:
                print(f"[ERROR] VirusTotal API error: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print(f"[ERROR] VirusTotal API timeout")
            return None
        except Exception as e:
            print(f"[ERROR] VirusTotal API exception: {e}")
            return None
    
    def check_ip(self, ip_address: str) -> Optional[Dict]:
        """Check IP address reputation"""
        print(f"[INFO] Checking IP in VirusTotal: {ip_address}")
        
        result = self._make_request(f"ip_addresses/{ip_address}")
        time.sleep(self.rate_limit_delay)  # Rate limiting
        
        if not result:
            return None
            
        # Extract relevant data
        data = result.get("data", {})
        attributes = data.get("attributes", {})
        last_analysis = attributes.get("last_analysis_stats", {})
        
        return {
            "malicious_count": last_analysis.get("malicious", 0),
            "harmless_count": last_analysis.get("harmless", 0),
            "suspicious_count": last_analysis.get("suspicious", 0),
            "undetected_count": last_analysis.get("undetected", 0),
            "reputation": attributes.get("reputation", 0),
            "country": attributes.get("country", "Unknown"),
            "as_owner": attributes.get("as_owner", "Unknown")
        }
    
    def check_domain(self, domain: str) -> Optional[Dict]:
        """Check domain reputation"""
        print(f"[INFO] Checking domain in VirusTotal: {domain}")
        
        result = self._make_request(f"domains/{domain}")
        time.sleep(self.rate_limit_delay)
        
        if not result:
            return None
            
        data = result.get("data", {})
        attributes = data.get("attributes", {})
        last_analysis = attributes.get("last_analysis_stats", {})
        
        return {
            "malicious_count": last_analysis.get("malicious", 0),
            "harmless_count": last_analysis.get("harmless", 0),
            "suspicious_count": last_analysis.get("suspicious", 0),
            "undetected_count": last_analysis.get("undetected", 0),
            "reputation": attributes.get("reputation", 0),
            "categories": attributes.get("categories", {})
        }
    
    def check_file_hash(self, file_hash: str) -> Optional[Dict]:
        """Check file hash (MD5, SHA1, SHA256)"""
        print(f"[INFO] Checking file hash in VirusTotal: {file_hash}")
        
        result = self._make_request(f"files/{file_hash}")
        time.sleep(self.rate_limit_delay)
        
        if not result:
            return None
            
        data = result.get("data", {})
        attributes = data.get("attributes", {})
        last_analysis = attributes.get("last_analysis_stats", {})
        
        return {
            "malicious_count": last_analysis.get("malicious", 0),
            "harmless_count": last_analysis.get("harmless", 0),
            "suspicious_count": last_analysis.get("suspicious", 0),
            "undetected_count": last_analysis.get("undetected", 0),
            "file_type": attributes.get("type_description", "Unknown"),
            "malware_families": attributes.get("popular_threat_classification", {}).get("suggested_threat_label", "Unknown")
        }
