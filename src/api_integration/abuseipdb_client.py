"""
AbuseIPDB API Integration Module
"""

import requests
import time
from typing import Dict, Optional

class AbuseIPDBClient:
    """Client for AbuseIPDB API v2"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }
        self.rate_limit_delay = 1  # 1000 requests per day, safe delay
        
    def check_ip(self, ip_address: str, max_age_days: int = 90) -> Optional[Dict]:
        """Check IP address for abuse reports"""
        print(f"[INFO] Checking IP in AbuseIPDB: {ip_address}")
        
        endpoint = f"{self.base_url}/check"
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
            "verbose": ""
        }
        
        try:
            response = requests.get(
                endpoint,
                headers=self.headers,
                params=params,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json().get("data", {})
                
                result = {
                    "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                    "total_reports": data.get("totalReports", 0),
                    "num_distinct_users": data.get("numDistinctUsers", 0),
                    "country_code": data.get("countryCode", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                    "domain": data.get("domain", "Unknown"),
                    "is_public": data.get("isPublic", False),
                    "is_whitelisted": data.get("isWhitelisted", False)
                }
                
                time.sleep(self.rate_limit_delay)
                return result
                
            elif response.status_code == 429:
                print(f"[WARNING] Rate limit hit for AbuseIPDB")
                return None
            else:
                print(f"[ERROR] AbuseIPDB API error: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print(f"[ERROR] AbuseIPDB API timeout")
            return None
        except Exception as e:
            print(f"[ERROR] AbuseIPDB API exception: {e}")
            return None
