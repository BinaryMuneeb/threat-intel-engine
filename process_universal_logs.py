#!/usr/bin/env python3
"""
Universal Log Processor
Works with ANY log file format - Apache, Nginx, Firewall, etc.
Extracts IPs, enriches with threat intelligence, stores in Elasticsearch
"""

import os
import sys
from dotenv import load_dotenv
from src.utils.universal_log_parser import UniversalLogParser
from src.enrichment.enrichment_engine import EnrichmentEngine
from src.utils.elasticsearch_sender import ElasticsearchSender

load_dotenv()

def main():
    if len(sys.argv) < 2:
        print("=" * 70)
        print("UNIVERSAL LOG PROCESSOR")
        print("=" * 70)
        print("\nUsage: python3 process_universal_logs.py <log_file>")
        print("\nSupported formats:")
        print("  - Apache/Nginx access logs")
        print("  - Firewall logs")
        print("  - Any log file containing IP addresses")
        print("\nExamples:")
        print("  python3 process_universal_logs.py /var/log/apache2/access.log")
        print("  python3 process_universal_logs.py /var/log/nginx/access.log")
        print("  python3 process_universal_logs.py data/access.log")
        print("=" * 70)
        sys.exit(1)
    
    log_file = sys.argv[1]
    
    if not os.path.exists(log_file):
        print(f"[ERROR] File not found: {log_file}")
        sys.exit(1)
    
    print("=" * 70)
    print("UNIVERSAL LOG PROCESSOR")
    print("=" * 70)
    print(f"Processing: {log_file}")
    print("=" * 70)
    
    # Initialize components
    parser = UniversalLogParser()
    engine = EnrichmentEngine(
        vt_api_key=os.getenv("VIRUSTOTAL_API_KEY"),
        abuse_api_key=os.getenv("ABUSEIPDB_API_KEY"),
        av_api_key=os.getenv("ALIENVAULT_API_KEY")
    )
    es_sender = ElasticsearchSender(
        es_host=os.getenv("ES_HOST"),
        es_user=os.getenv("ES_USER"),
        es_password=os.getenv("ES_PASSWORD")
    )
    
    print("\n[STEP 1] Parsing log file...")
    parsed_logs = parser.parse_file(log_file)
    print(f"[SUCCESS] Parsed {len(parsed_logs)} log entries")
    
    if len(parsed_logs) == 0:
        print("\n[WARNING] No valid log entries found!")
        print("The file may be empty or in an unsupported format.")
        sys.exit(0)
    
    # Extract unique IPs
    unique_ips = set()
    for log in parsed_logs:
        unique_ips.add(log['ip_address'])
    
    print(f"[SUCCESS] Found {len(unique_ips)} unique IP addresses")
    
    # Show sample
    print(f"\nSample IPs to be enriched:")
    for ip in list(unique_ips)[:5]:
        print(f"  - {ip}")
    if len(unique_ips) > 5:
        print(f"  ... and {len(unique_ips) - 5} more")
    
    # Enrich IPs
    print(f"\n[STEP 2] Enriching {len(unique_ips)} unique IPs with threat intelligence...")
    print(f"[WARNING] This will take approximately {len(unique_ips) * 16} seconds")
    print(f"           ({len(unique_ips) * 16 / 60:.1f} minutes)\n")
    
    enriched_data = {}
    
    for i, ip in enumerate(sorted(unique_ips), 1):
        print(f"[{i}/{len(unique_ips)}] Enriching: {ip}")
        
        enriched = engine.enrich_ip(ip)
        enriched_data[ip] = enriched
        
        score = enriched['threat_score']
        severity = enriched['calculated_severity']
        
        print(f"  → Score: {score}/100 | Severity: {severity}")
        
        if severity in ['HIGH', 'CRITICAL']:
            print(f"  ⚠️  THREAT DETECTED!")
    
    # Store in Elasticsearch
    print(f"\n[STEP 3] Storing enriched logs in Elasticsearch...")
    
    source_name = os.path.basename(log_file).replace('.log', '').replace('.txt', '')
    
    for i, log in enumerate(parsed_logs, 1):
        ip = log['ip_address']
        
        if ip in enriched_data:
            threat_data = enriched_data[ip]
            
            # Combine log data with threat intelligence
            alert = {
                # Log data
                "@timestamp": log['@timestamp'],
                "ip_address": ip,
                "http_method": log.get('http_method', '-'),
                "request_url": log.get('request_url', '-'),
                "response_code": log.get('response_code', 0),
                "user_agent": log.get('user_agent', '-'),
                "request_category": log.get('request_category', 'unknown'),
                "is_suspicious_request": log.get('is_suspicious', False),
                "original_log": log.get('original_log', ''),
                
                # Threat intelligence
                "threat_score": threat_data['threat_score'],
                "calculated_severity": threat_data['calculated_severity'],
                "virustotal_data": threat_data.get('virustotal_data', {}),
                "abuseipdb_data": threat_data.get('abuseipdb_data', {}),
                "alienvault_data": threat_data.get('alienvault_data', {}),
                "component_scores": threat_data.get('component_scores', {}),
                "enrichment_status": threat_data.get('enrichment_status', 'unknown'),
                
                # Metadata
                "alert_id": f"{source_name.upper()}-{i}",
                "source_system": source_name,
                "log_type": "access_log",
                "ioc_value": ip,
                "ioc_type": "ip"
            }
            
            es_sender.send_alert(alert)
            
            if i % 10 == 0:
                print(f"  [{i}/{len(parsed_logs)}] Stored {i} enriched logs...")
    
    print(f"  ✓ Stored all {len(parsed_logs)} enriched logs")
    
    # Summary
    print("\n" + "=" * 70)
    print("PROCESSING COMPLETE!")
    print("=" * 70)
    
    print(f"\nLog File:           {log_file}")
    print(f"Total Log Entries:  {len(parsed_logs)}")
    print(f"Unique IPs:         {len(unique_ips)}")
    print(f"Alerts Created:     {len(parsed_logs)}")
    
    # Threat summary
    severity_counts = {}
    for ip, data in enriched_data.items():
        sev = data['calculated_severity']
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    print(f"\nThreat Summary:")
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = severity_counts.get(sev, 0)
        if count > 0:
            print(f"  {sev}: {count} unique IPs")
    
    # Request categories
    category_counts = {}
    for log in parsed_logs:
        cat = log.get('request_category', 'unknown')
        category_counts[cat] = category_counts.get(cat, 0) + 1
    
    print(f"\nRequest Categories:")
    for cat, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"  {cat}: {count}")
    
    print("\n" + "=" * 70)
    print("VIEW RESULTS:")
    print("=" * 70)
    print(f"1. Open Kibana: http://localhost:5601")
    print(f"2. Go to Discover")
    print(f'3. Search: source_system: "{source_name}"')
    print(f"4. Filter by: calculated_severity:(HIGH OR CRITICAL)")
    print("=" * 70)
    
    # Engine stats
    stats = engine.get_statistics()
    print(f"\nAPI Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    print("\n" + "=" * 70)

if __name__ == "__main__":
    main()
