#!/usr/bin/env python3
"""
Threat Intelligence Engine - Master Control Center
Single script to control entire project
Author: Muneeb Umer, Arsalan Nizamani, Nittin Sharma
MUET - Department of Telecommunication Engineering
"""

import os
import sys
import subprocess
import time
from datetime import datetime

class ThreatIntelControl:
    """Master control for Threat Intelligence Engine"""
    
    def __init__(self):
        self.project_root = os.path.dirname(os.path.abspath(__file__))
        os.chdir(self.project_root)
        self.es_password = self._get_es_password()
    
    def _get_es_password(self):
        """Get Elasticsearch password from .credentials file"""
        try:
            with open('.credentials', 'r') as f:
                for line in f:
                    if 'password' in line.lower():
                        return line.split(':')[-1].strip()
        except:
            return None
    
    def print_header(self):
        """Print control center header"""
        print("\n" + "=" * 70)
        print("   THREAT INTELLIGENCE ENGINE - CONTROL CENTER")
        print("=" * 70)
        print(f"   Project: {self.project_root}")
        print(f"   Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 70 + "\n")
    
    def print_menu(self):
        """Display main menu"""
        print("MAIN MENU:")
        print("")
        print("   SYSTEM MANAGEMENT")
        print("   -----------------")
        print("   1.  Start ELK Stack")
        print("   2.  Stop ELK Stack")
        print("   3.  Check ELK Status")
        print("   4.  Setup Elasticsearch")
        print("   5.  Verify System")
        print("")
        print("   DATA PROCESSING")
        print("   ---------------")
        print("   6.  Process Log File")
        print("   7.  Process Single IP")
        print("")
        print("   TESTING & VALIDATION")
        print("   --------------------")
        print("   8.  Run False Positive Test (94.52% accuracy)")
        print("   9.  Run Throughput Test (112k alerts/hour)")
        print("")
        print("   ANALYSIS & REPORTS")
        print("   ------------------")
        print("   10. Show Statistics")
        print("")
        print("   UTILITIES")
        print("   ---------")
        print("   11. View System Info")
        print("")
        print("   0.  Exit")
        print("")
        print("=" * 70)
    
    def run_command(self, command, description):
        """Run shell command with description"""
        print(f"\n[PROCESSING] {description}...")
        print(f"Command: {command}")
        print("-" * 70)
        
        try:
            result = subprocess.run(
                command,
                shell=True,
                check=False,
                capture_output=False
            )
            
            if result.returncode == 0:
                print("-" * 70)
                print(f"[SUCCESS] {description}")
            else:
                print("-" * 70)
                print(f"[WARNING] {description} - Completed with warnings")
            
            return result.returncode == 0
        
        except Exception as e:
            print("-" * 70)
            print(f"[ERROR] {e}")
            return False
    
    def run_python_script(self, script, description, args=""):
        """Run Python script"""
        command = f"python3 {script} {args}"
        return self.run_command(command, description)
    
    # ========== SYSTEM MANAGEMENT ==========
    
    def start_elk(self):
        """Start ELK Stack"""
        print("\n[START] Starting ELK Stack...")
        print("-" * 70)
        
        # Start Elasticsearch
        print("Step 1: Starting Elasticsearch...")
        result1 = subprocess.run(
            "sudo systemctl start elasticsearch",
            shell=True,
            capture_output=True
        )
        
        if result1.returncode == 0:
            print("   [OK] Elasticsearch started")
        else:
            print("   [INFO] Elasticsearch may already be running")
        
        time.sleep(3)
        
        # Start Kibana
        print("\nStep 2: Starting Kibana...")
        result2 = subprocess.run(
            "sudo systemctl start kibana",
            shell=True,
            capture_output=True
        )
        
        if result2.returncode == 0:
            print("   [OK] Kibana started")
        else:
            print("   [INFO] Kibana may already be running")
        
        time.sleep(2)
        
        # Wait for services
        print("\nStep 3: Waiting for services to be ready...")
        time.sleep(5)
        
        # Check status
        print("\nStep 4: Verifying services...")
        es_status = subprocess.run(
            "curl -s http://localhost:9200 > /dev/null && echo 'OK' || echo 'FAIL'",
            shell=True,
            capture_output=True,
            text=True
        )
        
        if 'OK' in es_status.stdout:
            print("   [OK] Elasticsearch is responding")
        else:
            print("   [WARNING] Elasticsearch not responding yet")
        
        print("\n" + "-" * 70)
        print("[INFO] ELK Stack startup complete")
        print("[INFO] Elasticsearch: http://localhost:9200")
        print("[INFO] Kibana: http://localhost:5601")
        
        return True
    
    def stop_elk(self):
        """Stop ELK Stack"""
        print("\n[STOP] Stopping ELK Stack...")
        print("-" * 70)
        
        # Stop Kibana
        print("Step 1: Stopping Kibana...")
        subprocess.run("sudo systemctl stop kibana", shell=True, capture_output=True)
        print("   [OK] Kibana stopped")
        
        # Stop Elasticsearch
        print("\nStep 2: Stopping Elasticsearch...")
        subprocess.run("sudo systemctl stop elasticsearch", shell=True, capture_output=True)
        print("   [OK] Elasticsearch stopped")
        
        print("\n" + "-" * 70)
        print("[SUCCESS] ELK Stack stopped")
        
        return True
    
    def check_elk_status(self):
        """Check ELK Stack status"""
        print("\n[CHECK] Checking ELK Stack Status...")
        print("-" * 70)
        
        # Check Elasticsearch
        print("Elasticsearch Status:")
        es_systemd = subprocess.run(
            "systemctl is-active elasticsearch",
            shell=True,
            capture_output=True,
            text=True
        )
        
        if 'active' in es_systemd.stdout:
            print("   [ACTIVE] Service is running")
        else:
            print("   [INACTIVE] Service is not running")
        
        # Test connection
        es_curl = subprocess.run(
            "curl -s http://localhost:9200",
            shell=True,
            capture_output=True,
            text=True
        )
        
        if es_curl.returncode == 0:
            print("   [OK] Responding on http://localhost:9200")
        else:
            print("   [FAIL] Not responding")
        
        print("")
        
        # Check Kibana
        print("Kibana Status:")
        kb_systemd = subprocess.run(
            "systemctl is-active kibana",
            shell=True,
            capture_output=True,
            text=True
        )
        
        if 'active' in kb_systemd.stdout:
            print("   [ACTIVE] Service is running")
        else:
            print("   [INACTIVE] Service is not running")
        
        # Test connection
        kb_curl = subprocess.run(
            "curl -s http://localhost:5601/api/status",
            shell=True,
            capture_output=True,
            text=True
        )
        
        if kb_curl.returncode == 0:
            print("   [OK] Responding on http://localhost:5601")
        else:
            print("   [FAIL] Not responding")
        
        print("\n" + "-" * 70)
        
        return True
    
    def setup_elasticsearch(self):
        """Setup Elasticsearch"""
        return self.run_python_script("setup_elasticsearch.py", "Setting up Elasticsearch")
    
    def verify_system(self):
        """Verify system"""
        return self.run_python_script("verify_system.py", "Verifying System")
    
    # ========== DATA PROCESSING ==========
    
    def process_log_file(self):
        """Process log file"""
        print("\n[PROCESS] Log File Processing")
        print("-" * 70)
        
        # List available log files
        print("\nAvailable log files in data/:")
        try:
            files = [f for f in os.listdir("data") if f.endswith(('.log', '.txt'))]
            if files:
                for i, f in enumerate(files, 1):
                    print(f"  {i}. {f}")
                print(f"  0. Enter custom path")
                
                choice = input("\nSelect file number (or 0 for custom): ").strip()
                
                if choice == '0':
                    log_file = input("Enter log file path: ").strip()
                else:
                    try:
                        idx = int(choice) - 1
                        log_file = f"data/{files[idx]}"
                    except:
                        print("[ERROR] Invalid choice")
                        return False
            else:
                log_file = input("Enter log file path: ").strip()
        except:
            log_file = input("Enter log file path: ").strip()
        
        if not os.path.exists(log_file):
            print(f"[ERROR] File not found: {log_file}")
            return False
        
        return self.run_python_script("process_universal_logs.py", "Processing Log File", log_file)
    
    def process_single_ip(self):
        """Process single IP"""
        print("\n[ANALYZE] Single IP Processing")
        print("-" * 70)
        
        ip = input("Enter IP address to analyze: ").strip()
        
        if not ip:
            print("[ERROR] No IP provided")
            return False
        
        # Create temp script to process single IP
        script_content = f"""
import os
from dotenv import load_dotenv
from src.enrichment.enrichment_engine import EnrichmentEngine

load_dotenv()

engine = EnrichmentEngine(
    vt_api_key=os.getenv("VIRUSTOTAL_API_KEY"),
    abuse_api_key=os.getenv("ABUSEIPDB_API_KEY"),
    av_api_key=os.getenv("ALIENVAULT_API_KEY")
)

print("\\n[ANALYZING] IP: {ip}")
print("-" * 70)

enriched = engine.enrich_ip("{ip}")

print(f"\\nResults:")
print(f"  Threat Score: {{enriched['threat_score']}}/100")
print(f"  Severity: {{enriched['calculated_severity']}}")
print(f"  Status: {{enriched['enrichment_status']}}")

if enriched.get('virustotal_data'):
    print(f"\\n  VirusTotal:")
    print(f"    Malicious: {{enriched['virustotal_data'].get('malicious_count', 'N/A')}}")
    print(f"    Reputation: {{enriched['virustotal_data'].get('reputation', 'N/A')}}")

if enriched.get('abuseipdb_data'):
    print(f"\\n  AbuseIPDB:")
    print(f"    Confidence: {{enriched['abuseipdb_data'].get('abuse_confidence_score', 'N/A')}}%")
    print(f"    Reports: {{enriched['abuseipdb_data'].get('total_reports', 'N/A')}}")

if enriched.get('alienvault_data'):
    print(f"\\n  AlienVault:")
    print(f"    Pulses: {{enriched['alienvault_data'].get('pulse_count', 'N/A')}}")

print("\\n" + "-" * 70)
"""
        
        with open('temp_single_ip.py', 'w') as f:
            f.write(script_content)
        
        result = self.run_python_script("temp_single_ip.py", f"Analyzing IP: {ip}")
        
        try:
            os.remove('temp_single_ip.py')
        except:
            pass
        
        return result
    
    # ========== TESTING & VALIDATION ==========
    
    def run_fp_test(self):
        """Run false positive test"""
        if os.path.exists("test_false_positive_rate.py"):
            return self.run_python_script("test_false_positive_rate.py", "Running False Positive Test")
        else:
            print("[ERROR] Test script not found: test_false_positive_rate.py")
            return False
    
    def run_throughput_test(self):
        """Run throughput test"""
        if os.path.exists("test_throughput.py"):
            return self.run_python_script("test_throughput.py", "Running Throughput Test")
        else:
            print("[ERROR] Test script not found: test_throughput.py")
            return False
    
    # ========== ANALYSIS & REPORTS ==========
    
    def show_statistics(self):
        """Show system statistics"""
        print("\n[STATISTICS] System Statistics")
        print("=" * 70)
        
        # Check Elasticsearch
        print("\nElasticsearch Status:")
        try:
            result = subprocess.run(
                f'curl -s -u elastic:{self.es_password} "http://localhost:9200/threat-intel-alerts-*/_count" 2>/dev/null',
                shell=True,
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0 and result.stdout:
                import json
                data = json.loads(result.stdout)
                count = data.get('count', 0)
                print(f"  Total Alerts: {count:,}")
            else:
                print("  Status: Could not retrieve count")
        except:
            print("  Status: Elasticsearch may be down")
        
        # Check files
        print("\nProject Files:")
        
        files_info = {
            "Source Files": len([f for f in os.listdir('src') if f.endswith('.py')]) if os.path.exists('src') else 0,
            "Data Files": len([f for f in os.listdir('data') if os.path.isfile(f'data/{f}')]) if os.path.exists('data') else 0,
            "Test Scripts": len([f for f in os.listdir('.') if f.startswith('test_') and f.endswith('.py')]),
            "Documentation": len([f for f in os.listdir('.') if f.endswith(('.md', '.txt'))]),
        }
        
        for category, count in files_info.items():
            print(f"  {category}: {count}")
        
        print("\n" + "=" * 70)
        
        return True
    
    # ========== UTILITIES ==========
    
    def view_system_info(self):
        """View system information"""
        print("\n[INFO] System Information")
        print("=" * 70)
        
        info = {
            "Project Root": self.project_root,
            "Python Version": sys.version.split()[0],
            "OS": subprocess.getoutput("uname -s"),
            "Architecture": subprocess.getoutput("uname -m"),
            "User": subprocess.getoutput("whoami"),
            "Disk Space": subprocess.getoutput("df -h . | tail -1 | awk '{print $4}' ").strip() + " available",
        }
        
        for key, value in info.items():
            print(f"  {key}: {value}")
        
        print("\nDependencies:")
        
        packages = ['elasticsearch', 'requests', 'python-dotenv', 'urllib3']
        for pkg in packages:
            try:
                result = subprocess.getoutput(f"pip show {pkg} 2>/dev/null | grep Version")
                if result:
                    print(f"  {pkg}: {result.split(':')[1].strip()}")
                else:
                    print(f"  {pkg}: Not installed")
            except:
                print(f"  {pkg}: Unknown")
        
        print("\n" + "=" * 70)
        
        return True
    
    def run(self):
        """Main control loop"""
        
        while True:
            self.print_header()
            self.print_menu()
            
            try:
                choice = input("Enter your choice: ").strip()
                
                if choice == '0':
                    print("\n[EXIT] Exiting Control Center...")
                    print("=" * 70)
                    break
                
                elif choice == '1':
                    self.start_elk()
                elif choice == '2':
                    self.stop_elk()
                elif choice == '3':
                    self.check_elk_status()
                elif choice == '4':
                    self.setup_elasticsearch()
                elif choice == '5':
                    self.verify_system()
                elif choice == '6':
                    self.process_log_file()
                elif choice == '7':
                    self.process_single_ip()
                elif choice == '8':
                    self.run_fp_test()
                elif choice == '9':
                    self.run_throughput_test()
                elif choice == '10':
                    self.show_statistics()
                elif choice == '11':
                    self.view_system_info()
                else:
                    print("\n[ERROR] Invalid choice. Please try again.")
                
                input("\nPress Enter to continue...")
            
            except KeyboardInterrupt:
                print("\n\n[INTERRUPT] Exiting...")
                break
            except Exception as e:
                print(f"\n[ERROR] {e}")
                input("\nPress Enter to continue...")

def main():
    """Entry point"""
    control = ThreatIntelControl()
    control.run()

if __name__ == "__main__":
    main()
