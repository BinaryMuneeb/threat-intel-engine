"""
Elasticsearch Sender Module
Sends enriched threat intelligence data to Elasticsearch
"""

from elasticsearch import Elasticsearch
from typing import Dict, Optional
from datetime import datetime

class ElasticsearchSender:
    """Send enriched alerts to Elasticsearch"""
    
    def __init__(self, es_host: str, es_user: str, es_password: str):
        self.es = Elasticsearch(
            es_host,
            basic_auth=(es_user, es_password),
            verify_certs=False
        )
        
        # Test connection
        if self.es.ping():
            print("[INFO] Connected to Elasticsearch")
        else:
            print("[ERROR] Cannot connect to Elasticsearch")
    
    def send_alert(self, enriched_data: Dict) -> bool:
        """Send enriched alert to Elasticsearch"""
        
        # Generate index name with current date
        index_name = f"threat-intel-alerts-{datetime.utcnow().strftime('%Y.%m.%d')}"
        
        # Add alert_id if not present
        if "alert_id" not in enriched_data:
            enriched_data["alert_id"] = f"ALERT-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        
        try:
            # Index the document
            response = self.es.index(
                index=index_name,
                document=enriched_data
            )
            
            if response['result'] in ['created', 'updated']:
                print(f"[SUCCESS] Alert indexed in Elasticsearch: {response['_id']}")
                return True
            else:
                print(f"[WARNING] Unexpected result: {response['result']}")
                return False
                
        except Exception as e:
            print(f"[ERROR] Failed to index alert: {e}")
            return False
    
    def bulk_send_alerts(self, enriched_alerts: list) -> Dict:
        """Send multiple alerts in bulk"""
        success_count = 0
        failed_count = 0
        
        for alert in enriched_alerts:
            if self.send_alert(alert):
                success_count += 1
            else:
                failed_count += 1
        
        return {
            "total": len(enriched_alerts),
            "successful": success_count,
            "failed": failed_count,
            "success_rate": f"{(success_count/len(enriched_alerts)*100):.2f}%" if enriched_alerts else "0%"
        }
