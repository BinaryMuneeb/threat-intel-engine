"""
Threat Intelligence Enrichment Engine
Core module that orchestrates API calls and threat scoring
"""

import time
from datetime import datetime
from typing import Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from src.api_integration.virustotal_client import VirusTotalClient
from src.api_integration.abuseipdb_client import AbuseIPDBClient
from src.api_integration.alienvault_client import AlienVaultClient
from src.scoring.threat_scorer import ThreatScorer


class EnrichmentEngine:
    """Main enrichment engine for threat intelligence processing"""
    
    def __init__(self, vt_api_key: str, abuse_api_key: str, av_api_key: str):
        # Initialize API clients
        self.vt_client = VirusTotalClient(vt_api_key)
        self.abuse_client = AbuseIPDBClient(abuse_api_key)
        self.av_client = AlienVaultClient(av_api_key)
        
        # Initialize threat scorer
        self.scorer = ThreatScorer()
        
        # Statistics
        self.stats = {
            "total_enrichments": 0,
            "successful_enrichments": 0,
            "failed_enrichments": 0
        }
    
    def enrich_ip(self, ip_address: str) -> Dict:
        """
        Enrich IP address with threat intelligence from all sources
        Uses parallel API calls for speed
        """
        print(f"\n[INFO] Starting enrichment for IP: {ip_address}")
        start_time = time.time()
        
        # Parallel API calls using ThreadPoolExecutor
        results = {
            "virustotal": None,
            "abuseipdb": None,
            "alienvault": None
        }
        
        with ThreadPoolExecutor(max_workers=3) as executor:
            # Submit all API calls simultaneously
            future_vt = executor.submit(self.vt_client.check_ip, ip_address)
            future_abuse = executor.submit(self.abuse_client.check_ip, ip_address)
            future_av = executor.submit(self.av_client.check_ip, ip_address)
            
            # Collect results as they complete
            futures = {
                future_vt: "virustotal",
                future_abuse: "abuseipdb",
                future_av: "alienvault"
            }
            
            for future in as_completed(futures):
                source = futures[future]
                try:
                    results[source] = future.result()
                except Exception as e:
                    print(f"[ERROR] {source} failed: {e}")
                    results[source] = None
        
        # Calculate threat score
        scoring_result = self.scorer.calculate_weighted_score(
            results["virustotal"],
            results["abuseipdb"],
            results["alienvault"]
        )
        
        # Calculate processing time
        processing_time = int((time.time() - start_time) * 1000)  # milliseconds
        
        # Build enriched alert
        enriched_data = {
            "ioc_value": ip_address,
            "ioc_type": "ip",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "threat_score": scoring_result["threat_score"],
            "calculated_severity": scoring_result["severity"],
            "virustotal_data": results["virustotal"],
            "abuseipdb_data": results["abuseipdb"],
            "alienvault_data": results["alienvault"],
            "enrichment_timestamp": datetime.utcnow().isoformat() + "Z",
            "enrichment_sources": [k for k, v in results.items() if v is not None],
            "processing_time_ms": processing_time,
            "enrichment_status": "success" if any(results.values()) else "failed",
            "component_scores": scoring_result["component_scores"]
        }
        
        # Update statistics
        self.stats["total_enrichments"] += 1
        if enriched_data["enrichment_status"] == "success":
            self.stats["successful_enrichments"] += 1
        else:
            self.stats["failed_enrichments"] += 1
        
        print(f"[SUCCESS] Enrichment complete in {processing_time}ms")
        print(f"[RESULT] Threat Score: {scoring_result['threat_score']}/100 - Severity: {scoring_result['severity']}")
        
        return enriched_data
    
    def enrich_domain(self, domain: str) -> Dict:
        """Enrich domain with threat intelligence"""
        print(f"\n[INFO] Starting enrichment for Domain: {domain}")
        start_time = time.time()
        
        results = {
            "virustotal": None,
            "alienvault": None
        }
        
        with ThreadPoolExecutor(max_workers=2) as executor:
            future_vt = executor.submit(self.vt_client.check_domain, domain)
            future_av = executor.submit(self.av_client.check_domain, domain)
            
            futures = {
                future_vt: "virustotal",
                future_av: "alienvault"
            }
            
            for future in as_completed(futures):
                source = futures[future]
                try:
                    results[source] = future.result()
                except Exception as e:
                    print(f"[ERROR] {source} failed: {e}")
                    results[source] = None
        
        # Calculate threat score (no AbuseIPDB for domains)
        scoring_result = self.scorer.calculate_weighted_score(
            results["virustotal"],
            None,  # No AbuseIPDB for domains
            results["alienvault"]
        )
        
        processing_time = int((time.time() - start_time) * 1000)
        
        enriched_data = {
            "ioc_value": domain,
            "ioc_type": "domain",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "threat_score": scoring_result["threat_score"],
            "calculated_severity": scoring_result["severity"],
            "virustotal_data": results["virustotal"],
            "alienvault_data": results["alienvault"],
            "enrichment_timestamp": datetime.utcnow().isoformat() + "Z",
            "enrichment_sources": [k for k, v in results.items() if v is not None],
            "processing_time_ms": processing_time,
            "enrichment_status": "success" if any(results.values()) else "failed",
            "component_scores": scoring_result["component_scores"]
        }
        
        self.stats["total_enrichments"] += 1
        if enriched_data["enrichment_status"] == "success":
            self.stats["successful_enrichments"] += 1
        else:
            self.stats["failed_enrichments"] += 1
        
        print(f"[SUCCESS] Enrichment complete in {processing_time}ms")
        print(f"[RESULT] Threat Score: {scoring_result['threat_score']}/100 - Severity: {scoring_result['severity']}")
        
        return enriched_data
    
    def get_statistics(self) -> Dict:
        """Get enrichment statistics"""
        success_rate = 0
        if self.stats["total_enrichments"] > 0:
            success_rate = (self.stats["successful_enrichments"] / self.stats["total_enrichments"]) * 100
        
        return {
            **self.stats,
            "success_rate": f"{success_rate:.2f}%"
        }
