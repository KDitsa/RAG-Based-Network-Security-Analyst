
from collections import defaultdict

import networkx as nx
import pandas as pd


def correlate(events):
    """
    Correlate CIC-IDS2017 network flows using shared IP addresses.

    Only neighbouring flows within each IP group are connected.
    """

    if not events:
        return {
            "timeline": [],
            "relationships": [],
            "graph_nodes": 0,
            "graph_edges": 0,
            "correlation_available": False,
        }

    # Sort timestamps chronologically when available.
    def time_key(event):
        value = event.get("timestamp")

        if not value:
            return pd.Timestamp.min.tz_localize("UTC")

        parsed = pd.to_datetime(value, errors="coerce", utc=True)

        if pd.isna(parsed):
            return pd.Timestamp.min.tz_localize("UTC")

        return parsed

    timeline = sorted(events, key=time_key)

    graph = nx.Graph()
    groups = defaultdict(list)

    # Create graph nodes and group flows by IP.
    for index, event in enumerate(timeline):

        event_id = str(event.get("event_id", f"flow-{index}"))

        graph.add_node(
            event_id,
            source_ip=event.get("source_ip"),
            destination_ip=event.get("destination_ip"),
            timestamp=event.get("timestamp"),
        )

        for field in ("source_ip", "destination_ip"):

            ip = event.get(field)

            if ip:
                groups[(field, ip)].append(event_id)

    # Aggregate reasons for each pair of neighbouring flows.
    pair_reasons = defaultdict(set)

    for (field, ip), event_ids in groups.items():

        relation = f"same_{field}"

        for first_id, second_id in zip(
            event_ids,
            event_ids[1:]
        ):
            pair = tuple(sorted((first_id, second_id)))
            pair_reasons[pair].add(relation)

    relationships = []

    for (first_id, second_id), reasons in pair_reasons.items():

        reasons = sorted(reasons)

        graph.add_edge(
            first_id,
            second_id,
            relations=reasons,
        )

        relationships.append({
            "from": first_id,
            "to": second_id,
            "reasons": reasons,
        })

    return {
        "timeline": timeline,
        "relationships": relationships,
        "graph_nodes": graph.number_of_nodes(),
        "graph_edges": graph.number_of_edges(),
        "correlation_available": bool(groups),
    }
