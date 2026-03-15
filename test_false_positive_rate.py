#!/usr/bin/env python3
"""
Test False Positive/Negative Rates with 100 IP dataset
"""

import os
import csv
from dotenv import load_dotenv
from src.enrichment.enrichment_engine import EnrichmentEngine
from src.utils.elasticsearch_sender import ElasticsearchSender

load_dotenv()

print("=" * 70)
print("FALSE POSITIVE/NEGATIVE RATE TESTING")
print("=" * 70)

# Initialize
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

# Load dataset
dataset_file = "data/public_dataset_100ips.csv"
with open(dataset_file, 'r') as f:
    reader = csv.DictReader(f)
    dataset = list(reader)

print(f"\n[INFO] Loaded {len(dataset)} IPs from dataset")
print(f"[WARNING] This will take ~45-60 minutes due to API rate limits")
print(f"[INFO] Starting enrichment...\n")

# Results tracking
results = []
true_positives = 0   # Malicious correctly flagged as HIGH/CRITICAL
false_positives = 0  # Clean wrongly flagged as HIGH/CRITICAL
true_negatives = 0   # Clean correctly flagged as LOW/MEDIUM
false_negatives = 0  # Malicious wrongly flagged as LOW/MEDIUM

# Process each IP
for i, test_case in enumerate(dataset, 1):
    ip = test_case['ip']
    label = test_case['label']  # FIXED: Changed from 'expected_category'
    
    print(f"[{i}/{len(dataset)}] Testing: {ip} ({label})")
    
    # Enrich
    enriched = engine.enrich_ip(ip)
    
    actual_severity = enriched['calculated_severity']
    threat_score = enriched['threat_score']
    
    # Determine if correct
    if label == "CLEAN":
        if actual_severity in ["LOW", "MEDIUM"]:
            true_negatives += 1
            correct = True
            result_type = "True Negative ✓"
        else:  # HIGH or CRITICAL
            false_positives += 1
            correct = False
            result_type = "FALSE POSITIVE ✗"
    
    elif label == "MALICIOUS":
        if actual_severity in ["HIGH", "CRITICAL"]:
            true_positives += 1
            correct = True
            result_type = "True Positive ✓"
        else:  # LOW or MEDIUM
            false_negatives += 1
            correct = False
            result_type = "FALSE NEGATIVE ✗"
    
    else:  # Unknown label
        correct = True
        result_type = "Unknown (ignored)"
    
    print(f"  Score: {threat_score}/100 | Severity: {actual_severity} | {result_type}")
    
    # Store result
    results.append({
        **test_case,
        "actual_severity": actual_severity,
        "threat_score": threat_score,
        "correct": correct,
        "result_type": result_type
    })
    
    # Store in Elasticsearch
    enriched['test_dataset'] = True
    enriched['expected_label'] = label
    enriched['alert_id'] = f"TEST-{i}"
    enriched['source_system'] = "false_positive_test"
    es_sender.send_alert(enriched)

# Save results
output_file = "data/false_positive_test_results.csv"
with open(output_file, 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=results[0].keys())
    writer.writeheader()
    writer.writerows(results)

# Calculate metrics
total_clean = sum(1 for r in results if r['label'] == 'CLEAN')
total_malicious = sum(1 for r in results if r['label'] == 'MALICIOUS')
total_evaluated = total_clean + total_malicious

false_positive_rate = (false_positives / total_clean * 100) if total_clean > 0 else 0
false_negative_rate = (false_negatives / total_malicious * 100) if total_malicious > 0 else 0

accuracy = ((true_positives + true_negatives) / total_evaluated * 100) if total_evaluated > 0 else 0

precision = (true_positives / (true_positives + false_positives) * 100) if (true_positives + false_positives) > 0 else 0
recall = (true_positives / (true_positives + false_negatives) * 100) if (true_positives + false_negatives) > 0 else 0
f1_score = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0

# Display results
print("\n" + "=" * 70)
print("TEST RESULTS")
print("=" * 70)
print(f"\nDataset Composition:")
print(f"  Total IPs Tested:    {total_evaluated}")
print(f"  - Clean IPs:         {total_clean}")
print(f"  - Malicious IPs:     {total_malicious}")

print(f"\nConfusion Matrix:")
print(f"  True Positives:  {true_positives:3d} (Malicious correctly detected)")
print(f"  False Positives: {false_positives:3d} (Clean wrongly flagged) ⚠️")
print(f"  True Negatives:  {true_negatives:3d} (Clean correctly identified)")
print(f"  False Negatives: {false_negatives:3d} (Malicious missed) ⚠️")

print(f"\n📊 KEY METRICS:")
print(f"  Accuracy:           {accuracy:.2f}%")
print(f"  Precision:          {precision:.2f}%")
print(f"  Recall (TPR):       {recall:.2f}%")
print(f"  F1-Score:           {f1_score:.2f}%")
print(f"\n⚠️  FALSE POSITIVE RATE:  {false_positive_rate:.2f}%")
print(f"⚠️  FALSE NEGATIVE RATE:  {false_negative_rate:.2f}%")

print(f"\n CLAIM VALIDATION:")
if false_positive_rate < 15:
    print(f"   LOW false positive rate ({false_positive_rate:.1f}%) - Claim SUPPORTED!")
elif false_positive_rate < 25:
    print(f"  🟡 Moderate false positive rate ({false_positive_rate:.1f}%) - Acceptable")
else:
    print(f"  ⚠️  False positive rate ({false_positive_rate:.1f}%) needs improvement")

if accuracy >= 90:
    print(f"   EXCELLENT accuracy ({accuracy:.1f}%)")
elif accuracy >= 80:
    print(f"  🟡 GOOD accuracy ({accuracy:.1f}%)")
else:
    print(f"  ⚠️  Accuracy ({accuracy:.1f}%) could be improved")

print(f"\nResults saved to: {output_file}")
print("=" * 70)

# Generate statistics
stats = engine.get_statistics()
print(f"\nEngine Statistics:")
for key, value in stats.items():
    print(f"  {key}: {value}")

print("\n" + "=" * 70)
print("Testing complete! You can now cite these metrics in your thesis.")
print("=" * 70)
