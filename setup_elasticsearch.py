#!/usr/bin/env python3
"""
Setup Elasticsearch index template for Threat Intelligence data
"""

from elasticsearch import Elasticsearch
import json

# Elasticsearch connection
ES_HOST = "http://localhost:9200"
ES_USER = "YOUR_USERNAME"
ES_PASSWORD = "YOUR PASSWORD"

# Connect to Elasticsearch
es = Elasticsearch(
    ES_HOST,
    basic_auth=(ES_USER, ES_PASSWORD),
    verify_certs=False
)

# Test connection
if es.ping():
    print("[SUCCESS] Connected to Elasticsearch")
else:
    print("[ERROR] Cannot connect to Elasticsearch")
    exit(1)

# Define index template
index_template = {
    "index_patterns": ["threat-intel-alerts-*"],
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.refresh_interval": "5s"
        },
        "mappings": {
            "properties": {
                "alert_id": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "ioc_value": {"type": "keyword"},
                "ioc_type": {
                    "type": "keyword",
                    "fields": {
                        "text": {"type": "text"}
                    }
                },
                "original_severity": {"type": "keyword"},
                "calculated_severity": {"type": "keyword"},
                "threat_score": {"type": "integer"},
                
                # VirusTotal data
                "virustotal_data": {
                    "properties": {
                        "detection_ratio": {"type": "keyword"},
                        "malicious_count": {"type": "integer"},
                        "harmless_count": {"type": "integer"},
                        "suspicious_count": {"type": "integer"},
                        "undetected_count": {"type": "integer"},
                        "reputation": {"type": "integer"},
                        "malware_families": {"type": "keyword"}
                    }
                },
                
                # AbuseIPDB data
                "abuseipdb_data": {
                    "properties": {
                        "abuse_confidence_score": {"type": "integer"},
                        "total_reports": {"type": "integer"},
                        "country_code": {"type": "keyword"},
                        "isp": {"type": "text"}
                    }
                },
                
                # AlienVault OTX data
                "alienvault_data": {
                    "properties": {
                        "pulse_count": {"type": "integer"},
                        "pulses": {"type": "keyword"},
                        "malware_families": {"type": "keyword"},
                        "adversary": {"type": "keyword"}
                    }
                },
                
                # Enrichment metadata
                "enrichment_timestamp": {"type": "date"},
                "enrichment_sources": {"type": "keyword"},
                "processing_time_ms": {"type": "integer"},
                "enrichment_status": {"type": "keyword"},
                
                # Additional fields
                "description": {"type": "text"},
                "source_system": {"type": "keyword"}
            }
        }
    }
}

# Create index template
try:
    es.indices.put_index_template(
        name="threat-intel-alerts",
        body=index_template
    )
    print("[SUCCESS] Index template 'threat-intel-alerts' created successfully")
except Exception as e:
    print(f"[ERROR] Error creating index template: {e}")

# Create initial index
from datetime import datetime
index_name = f"threat-intel-alerts-{datetime.now().strftime('%Y.%m.%d')}"
try:
    if not es.indices.exists(index=index_name):
        es.indices.create(index=index_name)
        print(f"[SUCCESS] Index '{index_name}' created successfully")
    else:
        print(f"[INFO] Index '{index_name}' already exists")
except Exception as e:
    print(f"[ERROR] Error creating index: {e}")

# Verify setup
cluster_info = es.info()
print(json.dumps(dict(cluster_info), indent=2))
print("\n[SUCCESS] Elasticsearch setup complete!")
