import json
import pandas as pd
import requests
import streamlit as st

API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="Sentinel",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Sentinel — Network Security Analyst")
st.caption(
    "RAG-based autonomous network security investigation "
    "using CIC-IDS2017. Results require analyst validation."
)

# 1. CONNECT TO SENTINEL API

try:
    health = requests.get(f"{API_URL}/health", timeout=10)
    health.raise_for_status()

    feature_response = requests.get(
        f"{API_URL}/features",
        timeout=10
    )
    feature_response.raise_for_status()

    feature_names = feature_response.json()["features"]

    st.success("Sentinel API connected.")

except requests.RequestException as exc:
    st.error(
        "Cannot connect to Sentinel API. "
        "Start it using: uvicorn src.api:app --reload"
    )
    st.error(str(exc))
    st.stop()

# 2. UPLOAD CIC-IDS2017 DATA

st.header("1. Upload network traffic")

uploaded_file = st.file_uploader(
    "Upload your CIC-IDS2017 test CSV",
    type=["csv"]
)

if uploaded_file is None:
    st.info("Upload a CIC-IDS2017 CSV to begin investigation.")
    st.stop()

try:
    df = pd.read_csv(uploaded_file)

    if df.empty:
        st.error("The uploaded CSV is empty.")
        st.stop()

    required_metadata = [
        "Flow ID",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Destination Port",
        "Protocol",
        "Timestamp"
    ]

    missing_metadata = [
        col for col in required_metadata
        if col not in df.columns
    ]

    missing_features = [
        col for col in feature_names
        if col not in df.columns
    ]

    if missing_metadata or missing_features:
        st.error("CSV does not match the trained model.")

        if missing_metadata:
            st.write("Missing metadata:", missing_metadata)

        if missing_features:
            st.write("Missing model features:", missing_features)

        st.stop()

    st.success("CSV validation passed.")

except Exception as exc:
    st.error(f"Could not read CSV: {exc}")
    st.stop()

# 3. DISPLAY UPLOADED FLOWS

st.header("2. Network traffic overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total flows", len(df))
col2.metric("Model features", len(feature_names))
col3.metric("Unique source IPs", df["Source IP"].nunique())

display_columns = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
    "Protocol",
    "Timestamp"
]

st.dataframe(
    df[display_columns],
    use_container_width=True
)

if "Label" in df.columns:
    st.subheader("Dataset ground-truth labels (evaluation only)")
    st.write(df["Label"].value_counts())

# 4. INVESTIGATE ALL FLOWS

st.header("3. Run investigation")

if st.button("Investigate all flows", type="primary"):

    events = []
    validation_error = None

    # Convert every CSV row into a SecurityEvent.
    for index, row in df.iterrows():

        features = {}

        for name in feature_names:

            value = pd.to_numeric(
                pd.Series([row[name]]),
                errors="coerce"
            ).iloc[0]

            if pd.isna(value):
                validation_error = (
                    f"Missing or invalid feature '{name}' "
                    f"in CSV row {index + 1}."
                )
                break

            features[name] = float(value)

        if validation_error:
            break

        try:
            event = {
                "event_id": f"{row['Flow ID']}__row_{index}",
                "timestamp": str(row["Timestamp"]),
                "source_ip": str(row["Source IP"]),
                "destination_ip": str(row["Destination IP"]),
                "source_port": int(row["Source Port"]),
                "destination_port": int(row["Destination Port"]),
                "protocol": int(row["Protocol"]),
                "features": features
            }

        except (ValueError, TypeError, OverflowError):
            validation_error = (
                f"Invalid metadata in CSV row {index + 1}."
            )
            break

        events.append(event)

    if validation_error:
        st.error(validation_error)
        st.stop()

    if not events:
        st.error("No valid network flows found.")
        st.stop()

    try:
        results = []

        # Investigate each flow using the existing agent.
        progress = st.progress(0)

        with st.spinner("Sentinel is investigating network flows..."):

            for index, event in enumerate(events):

                response = requests.post(
                    f"{API_URL}/investigate",
                    json=event,
                    timeout=120
                )

                response.raise_for_status()
                results.append(response.json())

                progress.progress((index + 1) / len(events))

        # Correlate all flows together.
        correlation_response = requests.post(
            f"{API_URL}/correlate",
            json=events,
            timeout=120
        )

        correlation_response.raise_for_status()
        correlation = correlation_response.json()

        # Generate a report for the first event.
        flagged = next(
            (
                i for i, r in enumerate(results)
                if any(
                    r["detection"].get(m, {}).get("prediction") == 1
                    for m in ("random_forest", "xgboost")
                )
            ),
            0,
        )
        ordered = [events[flagged]] + events[:flagged] + events[flagged + 1:]

        report_response = requests.post(
            f"{API_URL}/report",
            json=ordered,
            timeout=120
        )

        report_response.raise_for_status()
        report_output = report_response.json()

        st.success(
            f"Investigation completed for {len(results)} flows."
        )

        # 5. DETECTION RESULTS

        st.header("4. Detection results")

        for index, result in enumerate(results):

            with st.expander(
                f"Flow {index + 1}: {events[index]['event_id']}",
                expanded=(index == 0)
            ):

                st.json(result["detection"])

                st.subheader("Detection evidence")

                for item in result.get("evidence", []):
                    st.write("•", item)

                st.write(
                    "Status:",
                    result.get("status", "Not specified")
                )

        # 6. CORRELATION RESULTS

        st.header("5. Network correlation graph")

        relationships = correlation.get("relationships", [])

        col1, col2 = st.columns(2)
        col1.metric("Graph nodes", correlation.get("graph_nodes", 0))
        col2.metric("Graph edges", correlation.get("graph_edges", 0))

        if relationships:
            MAX_EDGES = 100
            shown = relationships[:MAX_EDGES]
            used = {r[k] for r in shown for k in ("from", "to")}

            dot = ["graph G {", "rankdir=LR;", "node [shape=box, fontsize=10];"]

            for i, event in enumerate(correlation.get("timeline", [])):
                node_id = str(event.get("event_id", f"flow-{i}"))
                if node_id in used:
                    label = (f"Flow {i + 1}\n{event.get('source_ip')} to "
                             f"{event.get('destination_ip')}")
                    dot.append(f"{json.dumps(node_id)} [label={json.dumps(label)}];")

            for r in shown:
                reason = ", ".join(r["reasons"])
                dot.append(
                    f"{json.dumps(r['from'])} -- {json.dumps(r['to'])} "
                    f"[label={json.dumps(reason)}, fontsize=8];"
                )

            dot.append("}")
            st.graphviz_chart("\n".join(dot))

            if len(relationships) > MAX_EDGES:
                st.caption(f"Showing {MAX_EDGES} of {len(relationships)} edges.")

            st.subheader("Correlated relationships")
            st.dataframe(pd.DataFrame(relationships))
        else:
            st.info("No shared-IP relationships were found.")


        # 7. RAG KNOWLEDGE

        st.header("6. Retrieved knowledge and references")

        for index, result in enumerate(results, start=1):

            with st.expander(f"Flow {index} — RAG references"):

                documents = result.get(
                    "retrieved_knowledge", []
                )

                if not documents:
                    st.warning("No knowledge references retrieved.")

                for ref_index, doc in enumerate(
                    documents,
                    start=1
                ):

                    st.markdown(
                        f"**Reference {ref_index}: {doc['source']}**"
                    )

                    st.write(
                        f"Distance: {doc['distance']:.4f}"
                    )

                    st.write(doc["content"])

                    st.caption(
                        f"Chunk: {doc.get('chunk')}"
                    )

        # 8. INVESTIGATION REPORT

        st.header("7. Investigation report")

        report_markdown = report_output["report_markdown"]

        st.markdown(report_markdown)

        # 9. DOWNLOAD RESULTS

        st.header("8. Download investigation results")

        complete_output = {
            "investigations": results,
            "correlation": correlation,
            "report_markdown": report_markdown
        }

        st.download_button(
            "Download JSON investigation results",
            data=json.dumps(
                complete_output,
                indent=2,
                default=str
            ),
            file_name="sentinel_investigation_results.json",
            mime="application/json"
        )

        st.download_button(
            "Download Markdown investigation report",
            data=report_markdown,
            file_name="sentinel_investigation_report.md",
            mime="text/markdown"
        )

    except requests.RequestException as exc:
        st.error(f"Sentinel API request failed: {exc}")

    except (KeyError, TypeError, ValueError) as exc:
        st.error(f"Unexpected response or data error: {exc}")