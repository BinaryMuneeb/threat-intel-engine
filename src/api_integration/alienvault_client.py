"""
AlienVault OTX API Integration Module
"""

import requests
import time
from typing import Dict, Optional, List

class AlienVaultClient:
    """Client for AlienVault OTX API"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://otx.alienvault.com/api/v1"
        self.headers = {
            "X-OTX-API-KEY": self.api_key
        }
        self.rate_limit_delay = 1
        
    def check_ip(self, ip_address: str) -> Optional[Dict]:
        """Check IP address in OTX pulses"""
        print(f"[INFO] Checking IP in AlienVault OTX: {ip_address}")
        
        endpoint = f"{self.base_url}/indicators/IPv4/{ip_address}/general"
        
        try:
            response = requests.get(endpoint, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                result = {
                    "pulse_count": data.get("pulse_info", {}).get("count", 0),
                    "pulses": [p.get("name") for p in data.get("pulse_info", {}).get("pulses", [])[:5]],
                    "malware_families": list(set([
                        tag for p in data.get("pulse_info", {}).get("pulses", [])
                        for tag in p.get("tags", []) if "malware" in tag.lower()
                    ]))[:5],
                    "adversary": data.get("pulse_info", {}).get("pulses", [{}])[0].get("adversary", "Unknown") if data.get("pulse_info", {}).get("pulses") else "Unknown"
                }
                
                time.sleep(self.rate_limit_delay)
                return result
                
            else:
                print(f"[ERROR] AlienVault API error: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print(f"[ERROR] AlienVault API timeout")
            return None
        except Exception as e:
            print(f"[ERROR] AlienVault API exception: {e}")
            return None
    
    def check_domain(self, domain: str) -> Optional[Dict]:
        """Check domain in OTX pulses"""
        print(f"[INFO] Checking domain in AlienVault OTX: {domain}")
        
        endpoint = f"{self.base_url}/indicators/domain/{domain}/general"
        
        try:
            response = requests.get(endpoint, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                result = {
                    "pulse_count": data.get("pulse_info", {}).get("count", 0),
                    "pulses": [p.get("name") for p in data.get("pulse_info", {}).get("pulses", [])[:5]],
                    "malware_families": list(set([
                        tag for p in data.get("pulse_info", {}).get("pulses", [])
                        for tag in p.get("tags", []) if "malware" in tag.lower()
                    ]))[:5]
                }
                
                time.sleep(self.rate_limit_delay)
                return result
                
            else:
                print(f"[ERROR] AlienVault API error: {response.status_code}")
                return None
                
        except Exception as e:
            print(f"[ERROR] AlienVault API exception: {e}")
            return None
