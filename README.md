# 🛡️ PhishGuard - Phishing Email Analyzer

An intelligent, heuristic-driven phishing and malicious email detection web application built with **FastAPI** for high-performance backend processing and a modern **Tailwind CSS** interactive dashboard for the frontend.

Developed as a modular cybersecurity project for **Linux / Python (Sem 3)**.

---

## 📁 Modular Project Layout

```text
Project/
├── app/
│   ├── __init__.py               # App package initialization
│   ├── main.py                   # FastAPI app entrypoint, middleware, and router mounts
│   ├── config.py                 # Application settings, paths, and metadata
│   ├── models/
│   │   ├── __init__.py
│   │   └── email_models.py       # Pydantic validation schemas (requests, responses, findings)
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── views.py              # Frontend Jinja2 HTML landing page routes (GET /)
│   │   └── analyzer.py           # REST API endpoints (/api/analyze, /api/analyze-file, etc.)
├── services/
│   ├── __init__.py
│   ├── email_parser.py           # RFC 822 / MIME email parser service
│   └── prep_data.py              # Data harmonization & dataset preparation pipeline
├── data/
│   ├── master_emails.csv         # 173,420 unified, deduplicated & cleaned training records
│   ├── easy_ham/                 # Raw ham email files
│   ├── hard_ham/                 # Raw difficult ham email files
│   ├── spam_2/                   # Raw spam/phishing email files
│   └── *.csv                     # Raw heterogeneous CSV datasets
├── tests/
│   └── test_analyzer.py          # Automated verification test suite
├── requirements.txt              # Core project dependencies
├── run.py                        # Single-command application launcher
├── streamlit_app.py              # Optional companion Streamlit dashboard
└── README.md                     # Project documentation
```

---

## ⚡ Key Features

1. **Brand & Sender Spoofing Detection**:
   - Compares display names against domain names (e.g., impersonating Microsoft, PayPal, Chase while sending from random or free webmail domains).
   - Identifies `From` and `Reply-To` domain mismatches.

2. **Urgency & Social Engineering Scoring**:
   - Scans lexical cues inducing fear, panic, or false urgency (*"account suspended within 24 hours"*, *"immediate verification required"*).
   - Detects credential and financial harvesting language (*"password reset"*, *"wire transfer"*, *"gift card"*, *"SSN"*).

3. **URL & Domain Reputation Checks**:
   - Regex-based URL extraction from plain text and HTML.
   - Flags raw numeric IP address links (`http://192.168.1.1/login`).
   - Identifies URL shorteners (`bit.ly`, `tinyurl.com`) and high-abuse TLDs (`.xyz`, `.top`, `.click`, `.icu`).

4. **Malicious Attachment Analysis**:
   - Detects dangerous executables and scripts (`.exe`, `.scr`, `.bat`, `.vbs`, `.iso`).
   - Flags macro-enabled Office files (`.docm`, `.xlsm`).
   - Catches deceptive double extensions (e.g., `document.pdf.exe`).

5. **Multi-Mode Input**:
   - **Interactive Form**: Enter sender, subject, body, and attachments individually.
   - **Raw RFC 822**: Paste complete email headers + body.
   - **File Upload**: Upload `.eml` or `.txt` email files via multipart form upload.
   - **1-Click Preloaded Samples**: Instant test cases (Bank Scam, CEO BEC Fraud, Safe GitHub Notification, Package Courier Scam).

---

## 🚀 Quick Start Guide

### 1. Prerequisites & Virtual Environment

Ensure you have Python 3.9+ installed:

```bash
# On Linux / macOS:
python3 -m venv .venv
source .venv/bin/activate

# On Windows (PowerShell):
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Application

You can launch the web app using either method:

**Method A: Using the Launcher Script**
```bash
python run.py
```

**Method B: Using Uvicorn Directly**
```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### 4. Access the Interfaces

- 🌐 **Web Dashboard & Landing Page**: [http://127.0.0.1:8000](http://127.0.0.1:8000)
- 📚 **Interactive Swagger API Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- 📖 **ReDoc Documentation**: [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)

---

## 🧪 Optional Streamlit Dashboard

If you prefer testing with Streamlit as well:

```bash
pip install streamlit
streamlit run streamlit_app.py
```

---

## 📡 API Endpoints Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the HTML/Tailwind landing page & dashboard |
| `GET` | `/api/health` | Backend health check |
| `GET` | `/api/samples` | Retrieves built-in sample emails |
| `POST` | `/api/analyze` | Analyzes structured JSON email parameters |
| `POST` | `/api/analyze-raw` | Analyzes raw RFC 822 email text string |
| `POST` | `/api/analyze-file`| Analyzes uploaded `.eml` or `.txt` multipart file |
| `POST` | `/api/parse-email` | Parses uploaded `.eml` file into structured headers, body, URLs, and attachments |


---

## 📊 Dataset Harmonization Pipeline (`services/prep_data.py`)

A high-throughput normalization pipeline to prepare clean training data for NLP and machine learning models:

```bash
python services/prep_data.py
```

### Harmonization Summary:
- **Raw Folders Ingested**: `easy_ham` (2,551), `hard_ham` (250), `spam_2` (1,396) &rarr; **4,197 emails**
- **CSV Datasets Ingested**: `CEAS_08.csv`, `Enron.csv`, `Ling.csv`, `Nazario.csv`, `Nigerian_Fraud.csv`, `SpamAssasin.csv`, `phishing_email.csv`, `spam_ham_dataset.csv` &rarr; **170,116 emails**
- **Total Ingested**: 174,313 records
- **Duplicates Removed**: 893 records
- **Final Master Dataset**: `data/master_emails.csv` &rarr; **173,420 clean records** (263.27 MB)
  - **Ham (0)**: 84,988 records (49.0%)
  - **Spam / Phishing / Fraud (1)**: 88,432 records (51.0%)

---

## 🧠 Machine Learning & Explainability Pipeline (`services/train_model.py`)

A production-grade machine learning training workflow utilizing **XGBoost** and **SHAP** (SHapley Additive exPlanations):

```bash
python services/train_model.py
```

### Pipeline Overview:
1. **Stratified Split**: 80% Training (`138,736` samples) and 20% Testing (`34,684` samples).
2. **TF-IDF Vectorization**: 8,000 sublinear TF-IDF features with English stop-words removal.
3. **XGBoost Classifier**: Multi-threaded gradient boosted decision trees (`tree_method='hist'`).
4. **SHAP TreeExplainer**: Computes exact additive feature attributions for live threat explainability.
5. **Artifacts Saved** in [`models/`](file:///c:/Users/Lucky%20Sharma/Desktop/Sem%203/LINUX/Project/models):
   - `model.joblib`: Serialized XGBoost model
   - `vectorizer.joblib`: Serialized TF-IDF vectorizer
   - `explainer.joblib`: Serialized TreeExplainer object
   - `model_metadata.json`: Complete training parameters and evaluation metrics

### Test Set Performance (34,684 unseen emails):
| Metric | Score | Details |
| :--- | :--- | :--- |
| **Accuracy** | **96.84%** | `0.9684` |
| **Precision** | **95.16%** | `0.9516` |
| **Recall** | **98.82%** | `0.9882` (Caught 17,478 out of 17,686 test threats) |
| **F1-Score** | **96.96%** | `0.9696` |

```text
Confusion Matrix:
  [True Negatives  (Safe)   = 16,109  |  False Positives = 889   ]
  [False Negatives (Missed) = 208     |  True Positives  = 17,478]
```

---

## 🛡️ Educational & Project Defense Notes

- **Heuristic vs Machine Learning**: Rule-based heuristics offer 100% deterministic transparency for cybersecurity audits without requiring GPU training or black-box model inference.
- **Risk Scoring Algorithm**: Scores are calculated additively across 5 independent risk dimensions and capped at 100 with categorical thresholds:
  - `0 - 24`: **Safe** (Green)
  - `25 - 59`: **Suspicious** (Amber)
  - `60 - 100`: **High Phishing Risk** (Red)
