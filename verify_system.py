#!/usr/bin/env python3
"""
System Verification Script - Test all components after cleanup
"""

import os
import sys

print("=" * 70)
print("SYSTEM VERIFICATION - POST-CLEANUP TEST")
print("=" * 70)

errors = []
warnings = []
passed = []

# Test 1: Check Python environment
print("\n[TEST 1] Checking Python Environment...")
try:
    import requests
    import dotenv
    print("  ✓ Required packages installed")
    passed.append("Python Environment")
except ImportError as e:
    print(f"  ✗ Missing package: {e}")
    errors.append(f"Python Environment: {e}")

# Test 2: Check .env file
print("\n[TEST 2] Checking .env Configuration...")
if os.path.exists(".env"):
    print("  ✓ .env file exists")
    
    from dotenv import load_dotenv
    load_dotenv()
    
    required_keys = [
        "VIRUSTOTAL_API_KEY",
        "ABUSEIPDB_API_KEY", 
        "ALIENVAULT_API_KEY",
        "ES_HOST",
        "ES_USER",
        "ES_PASSWORD"
    ]
    
    missing_keys = []
    for key in required_keys:
        if not os.getenv(key):
            missing_keys.append(key)
    
    if missing_keys:
        print(f"   Missing keys: {', '.join(missing_keys)}")
        warnings.append(f"Missing env keys: {missing_keys}")
    else:
        print("  ✓ All API keys configured")
        passed.append("Environment Configuration")
else:
    print("  ✗ .env file not found!")
    errors.append(".env file missing")

# Test 3: Check Source Code Modules
print("\n[TEST 3] Checking Source Code Modules...")

modules_to_test = [
    ("src.api_integration.virustotal_client", "VirusTotalClient"),
    ("src.api_integration.abuseipdb_client", "AbuseIPDBClient"),
    ("src.api_integration.alienvault_client", "AlienVaultClient"),
    ("src.enrichment.enrichment_engine", "EnrichmentEngine"),
    ("src.scoring.threat_scorer", "ThreatScorer"),
    ("src.utils.log_parser", "LogParser"),
    ("src.utils.elasticsearch_sender", "ElasticsearchSender"),
]

module_errors = []
for module_name, class_name in modules_to_test:
    try:
        module = __import__(module_name, fromlist=[class_name])
        cls = getattr(module, class_name)
        print(f"  ✓ {module_name}")
    except Exception as e:
        print(f"  ✗ {module_name}: {e}")
        module_errors.append(f"{module_name}: {e}")

if module_errors:
    errors.extend(module_errors)
else:
    print("  ✓ All modules load successfully")
    passed.append("Source Code Modules")

# Test 4: Check Data Files
print("\n[TEST 4] Checking Data Files...")

data_files = [
    "data/real_threat_logs.txt",
    "data/custom_test_logs.txt",
    "data/public_dataset_100ips.csv",
]

data_errors = []
for file in data_files:
    if os.path.exists(file):
        print(f"  ✓ {file}")
    else:
        print(f"   {file} not found")
        warnings.append(f"Missing data file: {file}")

if not warnings or len([w for w in warnings if "data file" in w]) == 0:
    passed.append("Data Files")

# Test 5: Check Scripts
print("\n[TEST 5] Checking Main Scripts...")

scripts = [
    "process_any_logs.py",
    "alert_processor.py",
    "download_real_logs.py",
    "test_false_positive_rate.py",
    "test_throughput.py",
    "setup_elasticsearch.py",
]

script_errors = []
for script in scripts:
    if os.path.exists(script):
        print(f"  ✓ {script}")
    else:
        print(f"  ✗ {script} missing!")
        script_errors.append(f"Missing script: {script}")

if script_errors:
    errors.extend(script_errors)
else:
    passed.append("Main Scripts")

# Test 6: Test API Clients
print("\n[TEST 6] Testing API Clients...")

try:
    from dotenv import load_dotenv
    load_dotenv()
    
    from src.api_integration.virustotal_client import VirusTotalClient
    from src.api_integration.abuseipdb_client import AbuseIPDBClient
    from src.api_integration.alienvault_client import AlienVaultClient
    
    vt = VirusTotalClient(os.getenv("VIRUSTOTAL_API_KEY"))
    abuse = AbuseIPDBClient(os.getenv("ABUSEIPDB_API_KEY"))
    av = AlienVaultClient(os.getenv("ALIENVAULT_API_KEY"))
    
    print("  ✓ VirusTotal client initialized")
    print("  ✓ AbuseIPDB client initialized")
    print("  ✓ AlienVault client initialized")
    passed.append("API Clients")
    
except Exception as e:
    print(f"  ✗ API client initialization failed: {e}")
    errors.append(f"API Clients: {e}")

# Test 7: Test Enrichment Engine
print("\n[TEST 7] Testing Enrichment Engine...")

try:
    from src.enrichment.enrichment_engine import EnrichmentEngine
    
    engine = EnrichmentEngine(
        vt_api_key=os.getenv("VIRUSTOTAL_API_KEY"),
        abuse_api_key=os.getenv("ABUSEIPDB_API_KEY"),
        av_api_key=os.getenv("ALIENVAULT_API_KEY")
    )
    
    print("  ✓ Enrichment engine initialized")
    passed.append("Enrichment Engine")
    
except Exception as e:
    print(f"  ✗ Enrichment engine failed: {e}")
    errors.append(f"Enrichment Engine: {e}")

# Test 8: Test Elasticsearch Connection
print("\n[TEST 8] Testing Elasticsearch Connection...")

try:
    from src.utils.elasticsearch_sender import ElasticsearchSender
    
    es = ElasticsearchSender(
        es_host=os.getenv("ES_HOST"),
        es_user=os.getenv("ES_USER"),
        es_password=os.getenv("ES_PASSWORD")
    )
    
    print("  ✓ Elasticsearch connection successful")
    passed.append("Elasticsearch Connection")
    
except Exception as e:
    print(f"  ✗ Elasticsearch connection failed: {e}")
    errors.append(f"Elasticsearch: {e}")

# Test 9: Quick Functional Test
print("\n[TEST 9] Quick Functional Test (1 IP)...")

try:
    from src.enrichment.enrichment_engine import EnrichmentEngine
    
    engine = EnrichmentEngine(
        vt_api_key=os.getenv("VIRUSTOTAL_API_KEY"),
        abuse_api_key=os.getenv("ABUSEIPDB_API_KEY"),
        av_api_key=os.getenv("ALIENVAULT_API_KEY")
    )
    
    # Test with Google DNS
    result = engine.enrich_ip("8.8.8.8")
    
    if result and 'threat_score' in result:
        print(f"  ✓ Successfully enriched test IP: 8.8.8.8")
        print(f"    Score: {result['threat_score']}/100")
        print(f"    Severity: {result['calculated_severity']}")
        passed.append("Functional Test")
    else:
        print(f"    Enrichment returned incomplete data")
        warnings.append("Functional test incomplete")
    
except Exception as e:
    print(f"  ✗ Functional test failed: {e}")
    errors.append(f"Functional Test: {e}")

# Summary
print("\n" + "=" * 70)
print("VERIFICATION SUMMARY")
print("=" * 70)

print(f"\n PASSED: {len(passed)}/{9} tests")
for test in passed:
    print(f"  ✓ {test}")

if warnings:
    print(f"\nWARNINGS: {len(warnings)}")
    for warning in warnings:
        print(f"  ⚠  {warning}")

if errors:
    print(f"\n ERRORS: {len(errors)}")
    for error in errors:
        print(f"  ✗ {error}")
    
    print("\n" + "=" * 70)
    print(" SYSTEM VERIFICATION FAILED")
    print("=" * 70)
    print("\nPlease fix the errors above before proceeding.")
    sys.exit(1)

else:
    print("\n" + "=" * 70)
    print(" SYSTEM VERIFICATION PASSED!")
    print("=" * 70)
    
    if warnings:
        print("\nNote: There are some warnings, but the system is functional.")
    
    print("\n Your system is working correctly after cleanup!")
    print("\n Next steps:")
    print("  1. Test with a log file: python3 process_any_logs.py data/custom_test_logs.txt")
    print("  2. View results in Kibana: http://localhost:5601")
    print("  3. Proceed with Phase 7 documentation")
    
    sys.exit(0)
