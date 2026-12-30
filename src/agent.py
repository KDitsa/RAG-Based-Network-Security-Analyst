from .detector import Detector
from .rag import KnowledgeBase
from .correlation import correlate


class InvestigationAgent:
    """
    CIC-IDS2017 network-flow investigation agent.

    Combines:
    1. ML-based network intrusion detection
    2. Network-flow correlation
    3. MITRE ATT&CK and security knowledge retrieval

    Does not perform remediation or network actions.
    """

    def __init__(self):
        self.detector = Detector()
        self.knowledge = KnowledgeBase()

    def investigate(self, event: dict, related_events=None):

        related_events = related_events or [event]

        # 1. Extract the complete CIC-IDS2017 feature vector
        features = event.get("features", event)

        if not isinstance(features, dict) or not features:
            raise ValueError(
                "Event must contain CIC-IDS2017 model features."
            )

        # 2. Run all available detection models
        detection = self.detector.predict(features)

        rf = detection.get("random_forest", {})
        xgb = detection.get("xgboost", {})
        iso = detection.get("isolation_forest", {})
        ae = detection.get("autoencoder", {})

        # 3. Correlate network flows
        correlation = correlate(related_events)

        # 4. Identify evidence from actual detector outputs
        evidence = []
        indicators = []

        if rf.get("prediction") == 1:
            evidence.append(
                "Random Forest classified this network flow as attack-like."
            )
            indicators.append("network intrusion attack traffic detection")

        if xgb.get("prediction") == 1:
            evidence.append(
                "XGBoost classified this network flow as attack-like."
            )
            indicators.append("network intrusion attack traffic detection")

        if iso.get("is_anomaly"):
            evidence.append(
                "Isolation Forest identified an anomalous network flow."
            )
            indicators.append("network traffic anomaly detection")

        if ae.get("is_anomaly"):
            evidence.append(
                "Autoencoder reconstruction error exceeded its anomaly threshold."
            )
            indicators.append("unusual network flow behavior anomaly analysis")

        # 5. Use actual CIC-IDS2017 network metadata
        destination_port = event.get("destination_port")
        protocol = event.get("protocol")

        if destination_port is not None:
            indicators.append(
                f"network traffic destination port {destination_port}"
            )

        if protocol is not None:
            indicators.append(
                f"network protocol {protocol} flow analysis"
            )

        if correlation.get("relationships"):
            evidence.append(
                f"Found {len(correlation['relationships'])} "
                "relationships between network flows."
            )
            indicators.append(
                "correlated network flows shared source and destination IP addresses"
            )

        if not evidence:
            evidence.append(
                "No configured detector flagged this flow. "
                "This does not establish that the flow is benign."
            )

        # 6. Build a retrieval query from observed signals
        query = " ".join(dict.fromkeys(indicators))

        if not query:
            query = (
                "CIC-IDS2017 network intrusion detection "
                "network flow analysis and incident investigation"
            )

        flagged = 1 in (rf.get("prediction"), xgb.get("prediction"))
        if flagged:
            port = event.get("destination_port")
            service = {21: "FTP", 22: "SSH", 80: "HTTP web server",
                       443: "HTTPS web server"}.get(port, "network service")
            query = (f"{service} attack: brute force, denial of service or "
                     "port scan. Triage, containment and prevention.")
                     
        # 7. Retrieve relevant security knowledge
        retrieved = self.knowledge.retrieve(
            query,
            top_k=5
        )

        # 8. Return investigation results
        return {
            "event_id": event.get("event_id", "unknown"),
            "detection": detection,
            "correlation": correlation,
            "evidence": evidence,
            "investigation_query": query,
            "retrieved_knowledge": retrieved,
            "status": "requires_human_review",
            "limitations": [
                "Model predictions are triage signals, not proof of compromise.",
                "All detector inputs must follow the trained CIC-IDS2017 feature schema.",
                "Shared IP addresses indicate flow relationships, not necessarily malicious activity.",
                "CIC-IDS2017 network flows do not establish authentication or privilege-escalation activity.",
                "Retrieved knowledge provides supporting references, not proof of an attack.",
                "Human analyst review is required before incident confirmation."
            ]
        }
