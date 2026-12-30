from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw" / "CICIDS2017"
PROCESSED_DIR = DATA_DIR/ "processed"
PROCESSED_DATA_PATH = PROCESSED_DIR / "cicids2017_processed.csv"

KNOWLEDGE_DIR = ROOT / "knowledge"
ARTIFACT_DIR = ROOT / "artifacts"

ARTIFACT_DIR.mkdir(exist_ok=True)

NON_FEATURES = [
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Protocol",
    "Timestamp", "Label", "Binary_Label", "Attack_Category", "Source_File",
]