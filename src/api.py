from fastapi import FastAPI, HTTPException
from .schema import SecurityEvent
from .agent import InvestigationAgent
from .report import to_markdown

from .correlation import correlate

app = FastAPI(title="Sentinel Security Analyst", version="0.1.0")
agent = InvestigationAgent()


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel"}


@app.get("/features")
def get_features():
    return {"features": agent.detector.features}


@app.post("/investigate")
def investigate(event: SecurityEvent):
    return agent.investigate(event.model_dump())


@app.post("/report")
def report(events: list[SecurityEvent]):
    """The first event is investigated; all events give correlation context."""
    if not events:
        raise HTTPException(status_code=422, detail="No events supplied.")

    related = [
        e.model_dump(exclude={"features", "ground_truth_label"})
        for e in events
    ]
    result = agent.investigate(
        events[0].model_dump(exclude={"ground_truth_label"}),
        related_events=related,
    )
    return {"report_markdown": to_markdown(result), "result": result}

@app.post("/correlate")
def correlate_events(events: list[SecurityEvent]):
    event_data = [
        event.model_dump(exclude={"features", "ground_truth_label"})
        for event in events
    ]
    return correlate(event_data)