# Sentinel — RAG-Based Autonomous Network Security Analyst

Sentinel is an integrated network security investigation system that combines machine-learning intrusion detection, anomaly detection, Retrieval-Augmented Generation (RAG), IP-based flow correlation, and automated investigation reporting.

It analyzes network flow records from the CIC-IDS2017 dataset, identifies potentially malicious traffic, retrieves relevant cybersecurity knowledge, correlates related events, and generates structured investigation reports.

## 1. Project Objectives

The main objectives of Sentinel are to:

- Detect malicious network traffic using supervised machine-learning models.
- Identify unusual traffic patterns using unsupervised anomaly-detection models.
- Retrieve relevant cybersecurity knowledge using RAG.
- Correlate network events using shared source and destination IP addresses.
- Support security investigations through an automated investigation agent.
- Generate structured JSON investigation reports.
- Provide REST API and Streamlit dashboard interfaces.

## 2. System Architecture

Sentinel consists of the following components:

1. **Dataset Processing:** Inspects, cleans, and prepares CIC-IDS2017 network flow data.
2. **Machine Learning Detection:** Uses Random Forest and XGBoost for supervised classification.
3. **Anomaly Detection:** Uses Isolation Forest and an Autoencoder to identify unusual traffic.
4. **RAG Knowledge Retrieval:** Retrieves relevant information from MITRE ATT&CK, NIST, CISA, Wireshark documentation, and custom security notes.
5. **Event Correlation:** Connects events that share source or destination IP addresses.
6. **Investigation Agent:** Combines detection results, correlation information, and retrieved knowledge.
7. **Report Generation:** Produces structured investigation reports.
8. **FastAPI Backend:** Exposes investigation functionality through REST endpoints.
9. **Streamlit Dashboard:** Provides an interactive interface for analyzing network traffic.

## 3. Dataset

Sentinel uses the **CIC-IDS2017 GeneratedLabelledFlows dataset**.

**Dataset download:**

[Download GeneratedLabelledFlows.zip from Hugging Face](https://huggingface.co/datasets/bencorn/CICIDS2017/blob/main/csvs/GeneratedLabelledFlows.zip)

The archive contains approximately 284 MB of network flow CSV data.

Download and extract the ZIP file into:

`data/raw/CICIDS2017/`

The dataset contains network flow information such as:

- Source and destination IP addresses
- Source and destination ports
- Protocol
- Timestamp
- Network flow statistics
- Traffic labels

### Dataset preprocessing

The combined raw dataset contained 3,119,345 records and 85 columns.

Preprocessing included:

- Removing records with missing labels.
- Removing 203 exact duplicate records.
- Removing constant-value columns.
- Handling infinite and missing feature values.
- Preparing the dataset for model training and evaluation.

After removing missing-label records and duplicates, 2,830,540 records remained.

The resulting dataset contained:

| Traffic category | Records |
|---|---:|
| BENIGN | 2,272,895 |
| ATTACK | 557,645 |
| **Total** | **2,830,540** |

The binary classification task distinguishes benign traffic from attack traffic.

## 4. Machine Learning Models

Sentinel uses four detection models.

| Model | Detection approach |
|---|---|
| Random Forest | Supervised classification |
| XGBoost | Supervised classification |
| Isolation Forest | Unsupervised anomaly detection |
| Autoencoder | Neural-network-based anomaly detection |

Random Forest and XGBoost classify traffic using labelled training data. Isolation Forest and the Autoencoder provide complementary anomaly-detection signals.

### Model evaluation results

The following results were obtained from the project's evaluation split.

| Model | Accuracy | Precision | Recall | F1-score | PR-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Random Forest | 99.89% | 99.45% | 99.89% | 99.67% | 99.98% | 0.11% |
| XGBoost | 99.89% | 99.42% | 99.95% | 99.68% | 99.99% | 0.12% |
| Isolation Forest | 85.62% | 61.49% | 39.66% | 48.22% | 54.75% | 5.05% |
| Autoencoder | 89.06% | 70.67% | 60.19% | 65.01% | 75.54% | 5.07% |

XGBoost achieved the highest F1-score, recall, and PR-AUC among the evaluated models. Random Forest produced a slightly lower false-positive rate.

The unsupervised models provide additional anomaly-detection signals, although their evaluation performance was lower.

These results describe the current evaluation split and do not establish generalization to unseen capture days or real-world networks.

## 5. RAG Knowledge Base

Sentinel uses Retrieval-Augmented Generation (RAG) to retrieve cybersecurity reference material relevant to an investigation.

The knowledge base includes:

- **MITRE ATT&CK:** Enterprise, Mobile, and ICS techniques.
- **NIST:** Incident handling guidance.
- **CISA:** Incident response and vulnerability response playbooks.
- **Wireshark:** Network troubleshooting documentation.
- **Custom security notes:** Incident response, MITRE examples, and network baselines.

The RAG pipeline processes the knowledge sources, creates searchable document chunks, generates embeddings, and retrieves relevant content for investigation queries.

Retrieved information is used as supporting evidence and reference material, not as proof that a particular attack occurred.

## 6. Event Correlation

Sentinel correlates network events using shared source and destination IP addresses.

The correlation component:

- Groups events by shared IP addresses.
- Orders related events using timestamps.
- Creates relationships between associated events.
- Provides graph information for investigation and reporting.

These relationships indicate shared network identifiers. They do not independently establish causation or prove that events belong to the same attack.

## 7. Autonomous Investigation Agent

The investigation agent integrates the system's main components.

For an incoming network event, it:

1. Runs the available detection models.
2. Collects model predictions and anomaly scores.
3. Correlates the event with related network activity.
4. Retrieves relevant cybersecurity knowledge.
5. Organizes detection results and supporting evidence.
6. Identifies investigation limitations and whether human review is required.

The agent produces structured investigation results for the reporting and dashboard components.

## 8. Investigation Reports

Sentinel generates structured JSON reports containing information such as:

- Event and detection details.
- Model predictions and scores.
- Retrieved cybersecurity references.
- Correlation graph information.
- Related event relationships.
- Investigation limitations.
- Human-review requirements.

The reports are intended to support security analysts during investigation and triage.

## 9. API and Dashboard

### FastAPI

The backend exposes REST endpoints for system health checks, feature information, event investigation, event correlation, and report generation.

Main endpoints:

| Endpoint | Purpose |
|---|---|
| `/health` | Check API availability |
| `/features` | Retrieve model feature information |
| `/investigate` | Investigate a network event |
| `/correlate` | Correlate network events |
| `/report` | Generate an investigation report |

### Streamlit Dashboard

The Streamlit dashboard provides an interactive interface for:

- Uploading network flow CSV files.
- Validating input features.
- Running investigations.
- Viewing detection results.
- Exploring correlated events.
- Reviewing retrieved cybersecurity knowledge.
- Generating and downloading investigation reports.

## 10. Project Structure

The following is the logical project structure. Keep the actual file and directory names in your repository consistent with your implementation.

```text
sentinel_project/
│
├── data/
│   ├── raw/
│   │   └── CICIDS2017/
│   └── processed/
│
├── knowledge/
│   ├── mitre_attack/
│   │   ├── enterprise-attack.json
│   │   ├── mobile-attack.json
│   │   └── ics-attack.json
│   │
│   ├── incident_response/
│   │   ├── nist_incident_handling.pdf
│   │   └── cisa_incident_vulnerability_playbooks.pdf
│   │
│   ├── network_security/
│   │   └── wireshark_network_troubleshooting.pdf
│   │
│   └── existing_notes/
│       ├── incident_response.md
│       ├── mitre_examples.md
│       └── network_baseline.md
│
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── schema.py
│   ├── inspect_dataset.py
│   ├── prepare_dataset.py
│   ├── train.py
│   ├── detector.py
│   ├── test_detector.py
│   ├── rag.py
│   ├── test_rag.py
│   ├── correlation.py
│   ├── agent.py
│   ├── test_agent.py
│   ├── report.py
│   ├── api.py
│   ├── dashboard.py
│   └── create_dashboard_test_csv.py
│
├── artifacts/
├── requirements.txt
├── README.md
└── .gitignore
```

## 11. Installation and Setup

### Prerequisites

- Python 3.10 or later
- pip
- Git
- CIC-IDS2017 dataset

### Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd <YOUR_PROJECT_FOLDER>
```

### Create and activate a virtual environment

Windows:

```bash
python -m venv .venv
.venv\Scripts\activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Download the dataset

Download the [CIC-IDS2017 GeneratedLabelledFlows ZIP file](https://huggingface.co/datasets/bencorn/CICIDS2017/blob/main/csvs/GeneratedLabelledFlows.zip).

Extract its CSV files into:

```text
data/raw/CICIDS2017/
```

Ensure that the dataset is placed in the location expected by the project configuration.

## 12. Execution Order

Run the following commands from the project root directory, in the exact order shown.

### Step 1 — Inspect the dataset

```bash
python -m src.inspect_dataset
```

### Step 2 — Prepare the dataset

```bash
python -m src.prepare_dataset
```

### Step 3 — Train the detection models

```bash
python -m src.train
```

### Step 4 — Test the detector

```bash
python -m src.test_detector
```

### Step 5 — Build the RAG knowledge index

```bash
python -m src.rag --rebuild
```

### Step 6 — Test RAG retrieval

```bash
python -m src.test_rag
```

### Step 7 — Test the investigation agent

```bash
python -m src.test_agent
```

### Step 8 — Create dashboard test data

```bash
python -m src.create_dashboard_test_csv
```

### Step 9 — Start the FastAPI backend

```bash
uvicorn src.api:app --reload
```

The API will be available at:

`http://127.0.0.1:8000`

FastAPI documentation:

`http://127.0.0.1:8000/docs`

### Step 10 — Start the Streamlit dashboard

Open a **second terminal**, activate the same virtual environment, navigate to the project root, and run:

```bash
streamlit run src/dashboard.py
```

The dashboard will open in your browser.

Keep the FastAPI backend running while using the Streamlit dashboard.

## 13. Testing and Validation

The project includes separate tests for the main components:

- Dataset inspection and preprocessing.
- Machine-learning detector loading and predictions.
- RAG knowledge retrieval.
- Investigation agent execution.
- Dashboard test-data generation.
- API and dashboard integration.

The dashboard was tested with a sample dataset containing 21 network flows, 21 graph nodes, and 18 shared-IP relationships.

The sample investigation demonstrated that different detection models can produce different results for the same flow. This is expected because supervised classification and anomaly detection use different approaches.

## 14. Limitations

- Evaluation results depend on the CIC-IDS2017 dataset and the current evaluation split.
- Performance on unseen network environments has not been established.
- Isolation Forest and Autoencoder performance is lower than the supervised models in the current evaluation.
- Very rare attack categories have insufficient records for reliable class-specific conclusions.
- IP-based event correlation identifies associations, not causal relationships.
- RAG retrieval provides supporting references, but retrieved content may not always be directly relevant to an event.
- Investigation reports are intended to assist human analysts and should not replace security-analyst judgment.
- The current implementation uses structured Python-based investigation and report generation; an LLM-based summarization component is not part of the implemented system.

## 15. Future Enhancements

Possible future improvements include:

- Evaluation on additional network traffic datasets.
- Testing on unseen capture days and real-world network traffic.
- Improved event correlation using configurable time windows.
- Better RAG relevance evaluation and retrieval ranking.
- More detailed attack-chain analysis.
- Optional LLM-assisted investigation summaries with evidence-grounded validation.
- Additional dashboard visualizations and investigation features.

## 16. Conclusion

Sentinel demonstrates an integrated approach to network security investigation by combining supervised intrusion detection, unsupervised anomaly detection, cybersecurity knowledge retrieval, event correlation, and automated reporting.

By bringing these capabilities together through a FastAPI backend and Streamlit dashboard, the system provides a structured workflow for analyzing network traffic and supporting security investigations.

**Disclaimer:** Sentinel is an academic and research project. Its outputs are intended for investigation assistance and should be validated by a qualified security analyst before operational action.