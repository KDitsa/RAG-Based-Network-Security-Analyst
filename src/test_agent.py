import pandas as pd

from src.config import PROCESSED_DATA_PATH
from src.schema import SecurityEvent
from src.agent import InvestigationAgent


def main():

    print("\n========== SENTINEL AGENT TEST ==========\n")

    # 1. Load the investigation agent and trained models
    agent = InvestigationAgent()

    # 2. Read the actual model feature names
    feature_names = agent.detector.features

    # 3. Load only required CIC-IDS2017 columns
    metadata_columns = [
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Protocol",
        "Timestamp",
        "Label",
    ]

    required_columns = set(feature_names + metadata_columns)

    df = pd.read_csv(
        PROCESSED_DATA_PATH,
        usecols=lambda column: column in required_columns,
        nrows=100000,
    )

    # 4. Check required metadata columns
    required_metadata = [
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Protocol",
        "Timestamp",
    ]

    missing = [
        column for column in required_metadata
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing CIC-IDS2017 columns: {missing}"
        )

    # 5. Select multiple real flows from the same source IP
    df = df.dropna(subset=["Source IP", "Destination IP"])

    source_counts = df["Source IP"].value_counts()
    repeated_sources = source_counts[source_counts >= 2]

    if repeated_sources.empty:
        raise RuntimeError(
            "No repeated source IP found in the loaded rows."
        )

    selected_source = repeated_sources.index[0]

    sample = (
        df[df["Source IP"] == selected_source]
        .head(5)
        .copy()
    )

    print(f"Selected source IP: {selected_source}")
    print(f"Flows selected: {len(sample)}")

    # 6. Convert real dataset rows into SecurityEvent objects
    events = []

    for index, (_, row) in enumerate(sample.iterrows()):

        features = {
            name: float(row[name])
            for name in feature_names
            if pd.notna(row[name])
        }

        # Preserve every expected feature, including missing values.
        # The detector's preprocessing handles missing values.
        for name in feature_names:
            if name not in features:
                features[name] = float("nan")

        event = SecurityEvent(
            event_id=f"cic-flow-{index + 1}",
            timestamp=str(row["Timestamp"]),
            source_ip=str(row["Source IP"]),
            destination_ip=str(row["Destination IP"]),
            source_port=int(row["Source Port"]),
            destination_port=int(row["Destination Port"]),
            protocol=int(row["Protocol"]),
            features=features,
            ground_truth_label=str(row["Label"]),
        )

        events.append(event)

    # 7. Investigate the first flow using the other selected
    # flows as correlation context.
    target_event = events[0]

    result = agent.investigate(
        event=target_event.model_dump(exclude={"ground_truth_label"}),
        related_events=[
            event.model_dump(exclude={"ground_truth_label", "features"})
            for event in events
        ],
    )

    # 8. Display detection results
    print("\n========== DETECTION ==========\n")

    for model, output in result["detection"].items():
        print(f"{model}: {output}")

    # 9. Display correlation results
    print("\n========== CORRELATION ==========\n")

    print("Graph nodes:", result["correlation"]["graph_nodes"])
    print("Graph edges:", result["correlation"]["graph_edges"])

    for relationship in result["correlation"]["relationships"]:
        print(relationship)

    # 10. Display investigation evidence
    print("\n========== EVIDENCE ==========\n")

    for item in result["evidence"]:
        print("-", item)

    # 11. Display retrieved knowledge
    print("\n========== RETRIEVED KNOWLEDGE ==========\n")

    for item in result["retrieved_knowledge"]:
        print("Source:", item["source"])
        print("Distance:", item["distance"])
        print("Content:", item["content"][:300])
        print()

    # 12. Display evaluation-only ground truth
    # This is shown separately and is never sent to the agent.
    print("\n========== TEST DATA LABELS (EVALUATION ONLY) ==========\n")

    for event in events:
        print(event.event_id, ":", event.ground_truth_label)

    print("\n========== TEST COMPLETED ==========\n")


if __name__ == "__main__":
    main()
