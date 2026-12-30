from typing import Dict, Optional, Union
from pydantic import BaseModel


class SecurityEvent(BaseModel):
    """
    CIC-IDS2017 network flow.

    Metadata is used for identification and correlation.
    Features are used by the trained ML models.
    """

    event_id: str

    timestamp: Optional[str] = None

    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None

    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[int] = None

    # Complete numeric feature vector expected by the detector
    features: Dict[str, Union[float, int]]

    # Evaluation only; never used for detection or retrieval
    ground_truth_label: Optional[str] = None
