# NetGuard Enterprise AI™
### AI-Based Anomaly Detection Dashboard for Identifying Malicious Network Traffic

NetGuard Enterprise AI™ is a network security monitoring and anomaly detection platform designed to identify potentially malicious network traffic using machine learning. It combines network-flow analysis, live packet capture, security-tool alert integration, and website security inspection in a centralized dashboard.

The project aims to support network monitoring and threat identification by combining machine learning techniques with existing cybersecurity tools.

---

## 1. Project Overview

With the increasing use of digital networks, identifying suspicious network activities has become an important part of cybersecurity. Traditional intrusion detection systems primarily rely on predefined rules and signatures, which may not identify every unusual traffic pattern.

NetGuard Enterprise AI™ addresses this challenge by applying machine learning algorithms to network-flow features and providing a centralized interface for reviewing network activity and security alerts.

The system uses the UNSW-NB15 dataset for model training and evaluation and supports packet capture from a selected local network interface.

## 2. Key Features

- **Live Network Monitoring:** Captures network packets from a selected interface using Scapy and Npcap.
- **Machine Learning Detection:** Uses trained machine learning models to identify potentially suspicious network flows.
- **Multiple ML Models:** Supports Random Forest, XGBoost, and Isolation Forest for model evaluation.
- **Flow-Based Analysis:** Groups network packets into flows and extracts relevant network features.
- **Snort Integration:** Supports importing Snort fast-alert files and following configured alert files for new entries.
- **Suricata Integration:** Supports importing Suricata EVE JSON logs and following configured EVE JSON files.
- **Wireshark Integration:** Supports importing PCAP, PCAPNG, and supported CSV/JSON exports.
- **Website Security Inspection:** Performs rule-based checks of selected website security configurations, including TLS, HTTPS redirection, and HTTP security headers.
- **Centralized Dashboard:** Provides a single interface for viewing network activity, alerts, and security findings.
- **Authentication:** Uses JWT-based authentication and password hashing with bcrypt.

## 3. Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React |
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn, XGBoost |
| Packet Capture | Scapy, Npcap |
| Security Tools | Snort, Suricata, Wireshark/tshark |
| Database | SQLite |
| Authentication | JWT, bcrypt |
| Dataset | UNSW-NB15 |

## 4. Machine Learning Models

The project evaluates three machine learning algorithms:

1. **Random Forest:** An ensemble learning algorithm that combines multiple decision trees for classification.
2. **XGBoost:** A gradient boosting algorithm used to identify potentially malicious network flows.
3. **Isolation Forest:** An unsupervised anomaly detection algorithm that identifies unusual data patterns.

### Model Evaluation Results

The following results were obtained during evaluation using the UNSW-NB15 dataset.

| Metric | Random Forest | XGBoost | Isolation Forest |
|---|---:|---:|---:|
| Accuracy | 91.10% | 87.54% | 69.82% |
| Precision | 89.93% | 82.76% | 80.72% |
| Recall | 94.41% | 97.74% | 59.36% |
| F1-Score | 92.12% | 89.63% | 68.41% |
| ROC-AUC | 98.10% | 98.24% | Not recorded |

**Selected model:** XGBoost is used for live-flow inference because it achieved the highest recall among the evaluated models. This involves a trade-off with precision.

*Note: These are dataset evaluation results, not measured detection rates on live production network traffic.*

## 5. System Architecture

The application follows a frontend-backend architecture.

### Network Monitoring Workflow

1. Network packets are captured from the selected network interface.
2. Captured packets are processed and grouped into bidirectional network flows.
3. Relevant flow features are extracted.
4. The trained preprocessing pipeline prepares the features for model inference.
5. The XGBoost model generates a malicious-class score.
6. The application processes the prediction and displays the results in the dashboard.

### Security Tool Integration Workflow

1. Snort generates security alerts in its supported alert-file format.
2. Suricata generates structured security events in EVE JSON format.
3. Wireshark/tshark provides packet-capture data and supported exports.
4. The corresponding parsers extract relevant information.
5. The backend processes the supported imported data for centralized review.

## 6. Project Structure

```text
NetGuard-Enterprise-AI/
│
├── backend/
│   ├── core/
│   ├── db/
│   ├── ml/
│   ├── models/
│   ├── routers/
│   ├── services/
│   └── main.py
│
├── frontend/
│   ├── src/
│   ├── public/
│   └── package.json
│
├── models/
│   ├── live_preprocessor.joblib
│   ├── live_xgboost.joblib
│   └── live_metrics.json
│
├── tests/
│   ├── test_flow.py
│   ├── test_features.py
│   ├── test_parsers.py
│   ├── test_pcap_reader.py
│   └── test_verdict.py
│
├── scripts/
├── requirements.txt
├── README.md
└── FINAL_REVIEW_RUN_GUIDE.md
```

*The structure above is a high-level representation; individual files may vary by project version.*

## 7. Installation and Setup

### Prerequisites

- Python 3.11
- Node.js and npm
- Npcap (for packet capture on Windows)
- Git
- Windows administrator privileges may be required for certain packet-capture operations.

### Step 1: Clone the Repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd NetGuard-Enterprise-AI
```

### Step 2: Create a Python Virtual Environment

```bash
py -3.11 -m venv .venv
```

Activate the environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install Backend Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Install Frontend Dependencies

```bash
cd frontend
npm ci
```

Build the frontend:

```bash
npm run build
```

Return to the project root:

```bash
cd ..
```

### Step 5: Configure Admin Password

Before the first application launch, you can configure the initial admin password:

```powershell
$env:NAD_ADMIN_PASSWORD = 'Choose-A-Strong-Password'
```

This environment variable is used for initial admin account creation. It does not automatically change the password of an existing account.

### Step 6: Start the Backend Server

From the project root:

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

### Step 7: Open the Application

Open the following address in your browser:

```text
http://127.0.0.1:8000
```

If the initial default credentials have not been changed:

```text
Username: admin
Password: admin123
```

Change the default password immediately after the first login.

## 8. Database

The application uses SQLite for storing application data.

- Database: SQLite
- Database file: `network_anomaly.db`
- Database configuration: `backend/core/config.py`
- Database engine: `backend/db/database.py`

The database file is created or accessed according to the application's database configuration.

## 9. Testing

The project uses Python's `pytest` framework for automated backend testing.

Selected test modules include:

| Test File | Purpose |
|---|---|
| `test_flow.py` | Network-flow tracking and packet counters |
| `test_features.py` | Network feature extraction |
| `test_parsers.py` | Snort, Suricata, and Wireshark export parsing |
| `test_pcap_reader.py` | Packet-capture reading |
| `test_verdict.py` | Detection verdict logic |

Run the selected tests:

```bash
python -m pytest -q tests/test_flow.py tests/test_features.py tests/test_parsers.py tests/test_pcap_reader.py tests/test_verdict.py
```

**Recorded test result:** 21 selected tests passed.

Check Python syntax:

```bash
python -m compileall -q backend tests scripts
```

The complete backend test suite and frontend production build have not been fully verified in the review environment.

## 10. Limitations

- Live packet capture is limited to traffic visible on the selected network interface.
- The application does not automatically monitor every device on an enterprise network.
- Encrypted HTTPS payloads are not decrypted by the packet-capture module.
- Machine learning evaluation results on UNSW-NB15 do not guarantee identical performance on real-world traffic.
- Snort and Suricata require their own installation and configuration.
- Wireshark/tshark integration currently supports data import rather than continuous live-file monitoring.
- Website inspection is rule-based and is not a complete penetration-testing solution.
- The current application identifies and displays potentially malicious activity; it does not automatically block network traffic.

## 11. Future Enhancements

- Advanced real-time threat detection and flow analysis.
- Explainable AI using SHAP or LIME.
- Automated model retraining and concept-drift monitoring.
- Improved alert correlation and duplicate-alert reduction.
- Automated orchestration of Snort and Suricata.
- Distributed network monitoring using multiple sensors.
- Improved scalability and deployment using Docker.

## 12. Sustainable Development Goals (SDGs)

**SDG 9 – Industry, Innovation and Infrastructure:** Supports innovation in cybersecurity through machine learning-based network analysis and monitoring.

**SDG 16 – Peace, Justice and Strong Institutions:** Supports safer digital environments through network monitoring and suspicious-activity identification.

## 13. Project Information

**Project Title:** Development of an AI-Based Anomaly Detection Dashboard for Identifying Malicious Network Traffic

**Product Name:** NetGuard Enterprise AI™

**Degree:** Integrated M.Tech – Software Engineering

**Institution:** Vellore Institute of Technology, Vellore

**Project Guide:** Dr. Hemalatha S.

**Project Developer:** Ratnesh Chandra Pandey

---

## Disclaimer

This project is developed for academic and research purposes. It is a prototype for network monitoring and anomaly detection, not a replacement for a complete enterprise-grade security information and event management (SIEM) or intrusion prevention system (IPS). Testing should only be performed on networks and systems for which appropriate authorization has been obtained.
