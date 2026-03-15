<div align="center">

<img src="https://img.shields.io/badge/ELK%20Stack-8.x-005571?style=for-the-badge&logo=elastic&logoColor=white"/>
<img src="https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
<img src="https://img.shields.io/badge/VirusTotal-API-394EFF?style=for-the-badge&logo=virustotal&logoColor=white"/>
<img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge"/>
<img src="https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge"/>

# 🛡️ Threat Intelligence Integration & Enrichment Engine

### *Automated SOC Detection Capabilities via Multi-Source Threat Intelligence*

> **Final Year Project** · BS Cybersecurity · ELK Stack · Python · VirusTotal · AbuseIPDB · AlienVault OTX

[Features](#-features) • [Architecture](#-architecture) • [Project Structure](#-project-structure) • [Installation](#-installation) • [Usage](#-usage) • [Dashboard](#-kibana-dashboard) • [Team](#-team)

---

</div>

## 📌 Overview

The **Threat Intelligence Integration and Enrichment Engine** is an automated security platform that consolidates threat data from multiple authoritative sources — **VirusTotal**, **AbuseIPDB**, and **AlienVault OTX** — and enriches security alerts in real time. Built on the **ELK Stack** with a modular Python backend, it enables SOC analysts to investigate threats in seconds rather than minutes.

| Metric | Target | Status |
|--------|--------|--------|
| Alert Investigation Time Reduction | 60–70% | ✅ Achieved |
| API Integration Success Rate | >95% | ✅ Achieved |
| Enrichment Processing Time | <10 sec/alert | ✅ Achieved |
| Detection Accuracy | >95% | ✅ Achieved |

---

## ✨ Features

- 🔍 **Multi-Source Threat Intelligence** — Parallel async enrichment via VirusTotal, AbuseIPDB, and AlienVault OTX
- ⚖️ **Weighted Threat Scoring** — Classifies threats as `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`
- 📊 **Interactive Kibana Dashboards** — Real-time SOC visualizations
- 🌐 **Universal Log Parser** — Supports Apache, Nginx, and generic log formats
- 🚨 **Attack Pattern Detection** — Identifies SQLi, XSS, path traversal, RCE, and more
- 🧪 **Performance Testing** — Built-in throughput and false positive rate test scripts
- 🗂️ **Async Enrichment Pipeline** — Custom middleware for parallel API calls

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                      LOG SOURCES                             │
│        Apache │ Nginx │ Generic Formats (data/)              │
└───────────────────────┬──────────────────────────────────────┘
                        │
                        ▼
┌──────────────────────────────────────────────────────────────┐
│           src/utils/universal_log_parser.py                  │
│     IP Extraction │ URL Analysis │ Attack Pattern Detection  │
└───────────────────────┬──────────────────────────────────────┘
                        │
                        ▼
┌──────────────────────────────────────────────────────────────┐
│         src/enrichment/enrichment_engine.py  (Async)         │
│  ┌─────────────────┐ ┌──────────────┐ ┌───────────────────┐ │
│  │ virustotal_     │ │ abuseipdb_   │ │ alienvault_       │ │
│  │ client.py       │ │ client.py    │ │ client.py         │ │
│  └────────┬────────┘ └──────┬───────┘ └─────────┬─────────┘ │
└───────────┼────────────────┼───────────────────┼────────────┘
            └────────────────┼───────────────────┘
                             ▼
┌──────────────────────────────────────────────────────────────┐
│            src/scoring/threat_scorer.py                      │
│      LOW (0–30) │ MEDIUM (31–60) │ HIGH (61–80)             │
│                    CRITICAL (81–100)                         │
└───────────────────────┬──────────────────────────────────────┘
                        │
                        ▼
┌──────────────────────────────────────────────────────────────┐
│        src/utils/elasticsearch_sender.py                     │
│              threat-intel-* index                            │
└───────────────────────┬──────────────────────────────────────┘
                        │
                        ▼
┌──────────────────────────────────────────────────────────────┐
│                  Kibana Dashboards                           │
│       dashboard/DASHBAORD1.png │ DASBOARD2.png               │
└──────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
threat-intel-engine/
│
├── src/                                  # Core source code
│   ├── api_integration/                  # Threat intelligence API clients
│   │   ├── virustotal_client.py          # VirusTotal API integration
│   │   ├── abuseipdb_client.py           # AbuseIPDB API integration
│   │   └── alienvault_client.py          # AlienVault OTX API integration
│   │
│   ├── enrichment/
│   │   └── enrichment_engine.py          # Async parallel enrichment pipeline
│   │
│   ├── scoring/
│   │   └── threat_scorer.py              # Weighted threat scoring algorithm
│   │
│   └── utils/
│       ├── universal_log_parser.py       # Universal log parser (Apache/Nginx/generic)
│       └── elasticsearch_sender.py       # Elasticsearch indexing & sending
│
├── data/                                 # Log files & test datasets
│   ├── access.log                        # Primary Apache access log
│   ├── sample_access.log                 # Sample log for testing
│   ├── real_threat_logs.txt              # Curated real threat log entries
│   ├── any_logs.txt                      # Generic log input
│   ├── public_dataset_100ips.csv         # Public IP dataset for benchmarking
│   └── false_positive_test_results.csv   # False positive test output
│
├── dashboard/                            # Kibana dashboard screenshots
│   ├── DASHBAORD1.png                    # SOC Overview Dashboard
│   └── DASBOARD2.png                     # Threat Analysis Dashboard
│
├── docs/                                 # Project documentation
│
├── process_universal_logs.py             # Main batch log processing script
├── setup_elasticsearch.py               # Elasticsearch index & mapping setup
├── verify_system.py                      # System health check
├── project_control.py                    # System control center
├── test_throughput.py                    # Performance/throughput testing
├── test_false_positive_rate.py           # False positive rate evaluation
│
├── requirements.txt                      # Python dependencies
├── .env.example                          # Environment variable template
└── .gitignore
```

---

## ⚙️ Installation

### Prerequisites

| Requirement | Version |
|-------------|---------|
| Python | 3.8+ |
| Elasticsearch | 8.x |
| Kibana | 8.x |
| Ubuntu (recommended) | 22.04 LTS |

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/threat-intel-engine.git
cd threat-intel-engine
```

### 2. Set Up Python Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Install & Start ELK Stack

```bash
# Elasticsearch
sudo apt-get install elasticsearch
sudo systemctl start elasticsearch
sudo systemctl enable elasticsearch

# Kibana
sudo apt-get install kibana
sudo systemctl start kibana
sudo systemctl enable kibana
```

Verify both are running:
```bash
curl http://localhost:9200    # Elasticsearch cluster info
curl http://localhost:5601    # Kibana status
```

### 5. Configure Environment Variables

```bash
cp .env.example .env
nano .env
```

```env
ELASTICSEARCH_HOST=http://localhost:9200
ELASTICSEARCH_INDEX=threat-intel-alerts

VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
ALIENVAULT_API_KEY=your_alienvault_otx_api_key_here
```

### 6. Initialize Elasticsearch Index

```bash
python setup_elasticsearch.py
```

### 7. Verify System Health

```bash
python verify_system.py
```

---

## 🚀 Usage

### Batch Log Processing

```bash
source venv/bin/activate
python process_universal_logs.py
```

Reads from `data/access.log`, enriches each IP via 3 APIs, scores threats, and indexes into Elasticsearch.

### System Control Center

```bash
python project_control.py
```

Interactive menu to start/stop components and check live system status.

### Performance Testing

```bash
# Test processing throughput
python test_throughput.py

# Evaluate false positive rate
python test_false_positive_rate.py
```

Results are saved to `data/false_positive_test_results.csv`.

---

## 📊 Kibana Dashboard

Open Kibana at `http://localhost:5601` → navigate to **Dashboards** after ingesting data.

### Dashboard Preview

| SOC Overview | Threat Analysis |
|:---:|:---:|
| ![Dashboard 1](dashboard/DASHBAORD1.png) | ![Dashboard 2](dashboard/DASBOARD2.png) |

### Panels Included

| Panel | Description |
|-------|-------------|
| 🔢 **Total Alerts** | Count of all processed security alerts |
| 🚨 **High Priority Threats** | Alerts classified as HIGH or CRITICAL |
| 📈 **Average Threat Score** | Mean weighted score across all alerts |
| 🥧 **Severity Distribution** | Pie chart — LOW / MEDIUM / HIGH / CRITICAL |
| 📂 **Request Categories** | Normal vs suspicious vs attack traffic |
| 🌐 **Top Malicious IPs** | Highest-scoring source IP leaderboard |

> **Tip:** Enable Kibana auto-refresh at 5–10s interval for live updates.

---

## 🔗 API Integrations

| API | Purpose | Free Tier |
|-----|---------|-----------|
| [VirusTotal](https://www.virustotal.com/gui/join-us) | Malware & URL reputation | ✅ 500 req/day |
| [AbuseIPDB](https://www.abuseipdb.com/register) | IP abuse confidence score | ✅ 1,000 req/day |
| [AlienVault OTX](https://otx.alienvault.com) | Threat indicator feeds | ✅ Free (registered) |

---

## 🧠 Threat Scoring Algorithm

Defined in `src/scoring/threat_scorer.py`:

```
Threat Score = (VirusTotal  × 0.35)
             + (AbuseIPDB   × 0.35)
             + (AlienVault  × 0.30)
             + URL Suspicion Modifier
             + Attack Pattern Modifier
```

| Score | Severity | Action |
|-------|----------|--------|
| 0 – 30 | 🟢 LOW | Log & monitor |
| 31 – 60 | 🟡 MEDIUM | Schedule investigation |
| 61 – 80 | 🔴 HIGH | Prioritize response |
| 81 – 100 | 🚨 CRITICAL | Immediate action required |

---

## 📦 Dependencies

```
elasticsearch>=8.0.0      # ELK Stack client
requests>=2.31.0          # HTTP API calls
aiohttp>=3.9.0            # Async parallel enrichment
OTXv2>=1.5.12             # AlienVault OTX SDK
python-dotenv>=1.0.0      # Environment variable management
python-dateutil>=2.8.2    # Log timestamp parsing
colorama>=0.4.6           # Colored terminal output
tqdm>=4.66.0              # Progress bars
```

---

## 🔒 Security Notes

- **Never commit your `.env` file** — it is excluded via `.gitignore`
- Rotate API keys periodically
- Do not expose Elasticsearch port `9200` to the public internet without authentication
- For production, enable Elasticsearch TLS and user authentication

---

## 👥 Team

| Name | Student ID | Role |
|------|-----------|------|
| **Muneeb Umer** | 22BSCYS008 | Group Leader · Backend & ELK Integration |
| **Arsalan Nizamani** | 22BSCYS035 | API Integration & Enrichment Pipeline |
| **Nittin Sharma** | 22BSCYS016 | Dashboard Development & Testing |

**Supervisor:** Engr. Talha Kaim Khani  
**Co-Supervisor:** Engr. Saqib Hussain  
**Institution:** Mehran University of Engineering & Technology, Jamshoro  
**Program:** BS Cybersecurity · Final Year Project 2025

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgements

- [Elastic](https://elastic.co) for the open-source ELK Stack
- [VirusTotal](https://virustotal.com), [AbuseIPDB](https://abuseipdb.com), [AlienVault OTX](https://otx.alienvault.com) for free-tier APIs
- MITRE ATT&CK Framework for threat classification standards
- NIST Cybersecurity Framework for operational guidelines

---

<div align="center">

⭐ **If this project helped you, please consider giving it a star!**

Made with ❤️ for the cybersecurity community · Mehran UET · 2025

</div>
