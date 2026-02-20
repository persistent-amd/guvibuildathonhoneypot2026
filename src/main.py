from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from src.agent import build_agent_notes, generate_reply
from src.config import settings
from src.detection import detect_scam
from src.extraction import extract_intelligence, merge_intelligence
from src.models import Intelligence, Message, SessionState
from src.state import store


app = FastAPI(
    title="Agentic Honeypot API",
    version="1.0.0",
    description="Scam detection and autonomous honeypot engagement API.",
)


def _confidence_from_score(score: float) -> str:
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


def _validate_auth(request: Request) -> JSONResponse | None:
    if not settings.api_key:
        return None

    provided = request.headers.get("x-api-key", "")
    if provided == settings.api_key:
        return None

    return JSONResponse(
        status_code=401,
        content={"status": "error", "reply": "Unauthorized: invalid x-api-key"},
    )


def _build_messages(
    history_payload: Any,
    incoming_payload: dict[str, Any],
) -> list[Message]:
    parsed: list[Message] = []

    if isinstance(history_payload, list):
        for item in history_payload:
            if not isinstance(item, dict):
                continue
            msg = Message.from_payload(item)
            if msg.text:
                parsed.append(msg)

    incoming = Message.from_payload(incoming_payload if isinstance(incoming_payload, dict) else {})
    if incoming.text:
        parsed.append(incoming)

    return parsed


def _extract_from_messages(messages: list[Message]) -> Intelligence:
    extracted = Intelligence()
    for msg in messages:
        if msg.sender == "user":
            continue
        merge_intelligence(extracted, extract_intelligence(msg.text))
    return extracted


def _calculate_duration_seconds(messages: list[Message], fallback_start: datetime) -> int:
    now = datetime.now(tz=timezone.utc)
    plausible_timestamps = []

    for msg in messages:
        ts = msg.timestamp
        if ts is None:
            continue
        # Ignore stale/future timestamps that can inflate duration unexpectedly.
        if ts > now:
            continue
        if (now - ts).total_seconds() > 3600:
            continue
        plausible_timestamps.append(ts)

    if plausible_timestamps:
        start = min(plausible_timestamps)
        end = max(plausible_timestamps)
        seconds = int((end - start).total_seconds())
        if 0 <= seconds <= 1800:
            return max(seconds, 1 if messages else 0)

    elapsed = int((now - fallback_start).total_seconds())
    heuristic = max(elapsed, len(messages) * 18)
    bounded = min(max(heuristic, 1 if messages else 0), 600)
    return bounded


def _missing_targets(intel: Intelligence) -> list[str]:
    ordered = [
        "phoneNumbers",
        "bankAccounts",
        "upiIds",
        "phishingLinks",
        "emailAddresses",
        "caseIds",
    ]
    payload = intel.to_payload()
    return [field for field in ordered if not payload.get(field)]


def _update_detection(session: SessionState, text_for_analysis: str) -> None:
    result = detect_scam(text_for_analysis)

    if result.score >= session.scam_score:
        session.scam_score = result.score
        session.scam_type = result.scam_type
        session.confidence_level = result.confidence_level

    session.scam_detected = session.scam_detected or result.detected
    if session.scam_detected and session.confidence_level == "low":
        session.confidence_level = _confidence_from_score(max(session.scam_score, 0.5))
    session.red_flags.update(result.red_flags)


def _build_response(session: SessionState, reply: str) -> dict[str, Any]:
    intelligence_payload = session.intelligence.to_payload()
    total_messages = len(session.messages)
    duration_seconds = _calculate_duration_seconds(session.messages, session.created_at)

    final_output = {
        "sessionId": session.session_id,
        "scamDetected": session.scam_detected,
        "totalMessagesExchanged": total_messages,
        "engagementDurationSeconds": duration_seconds,
        "extractedIntelligence": intelligence_payload,
        "agentNotes": build_agent_notes(session),
        "scamType": session.scam_type,
        "confidenceLevel": session.confidence_level,
    }

    return {
        "status": "success",
        "reply": reply,
        "sessionId": session.session_id,
        "scamDetected": session.scam_detected,
        "scamType": session.scam_type,
        "confidenceLevel": session.confidence_level,
        "engagementMetrics": {
            "engagementDurationSeconds": duration_seconds,
            "totalMessagesExchanged": total_messages,
        },
        "extractedIntelligence": intelligence_payload,
        "finalOutput": final_output,
    }


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "sessionsTracked": store.count()}


@app.get("/final-output/{session_id}")
async def final_output(session_id: str) -> JSONResponse:
    session = store.get_or_create(session_id)
    response = _build_response(session, reply="")
    return JSONResponse(status_code=200, content=response["finalOutput"])


@app.post("/honeypot")
@app.post("/detect")
async def honeypot(request: Request) -> JSONResponse:
    auth_error = _validate_auth(request)
    if auth_error is not None:
        return auth_error

    try:
        payload = await request.json()
    except Exception:
        payload = {}

    if not isinstance(payload, dict):
        payload = {}

    session_id = str(payload.get("sessionId", "unknown-session")).strip() or "unknown-session"
    message_payload = payload.get("message", {})
    history_payload = payload.get("conversationHistory", [])

    session = store.get_or_create(session_id)
    session.messages = _build_messages(history_payload, message_payload)

    combined_text = " ".join(msg.text for msg in session.messages if msg.sender != "user")
    _update_detection(session, combined_text)

    newly_extracted = _extract_from_messages(session.messages)
    merge_intelligence(session.intelligence, newly_extracted)

    incoming_text = ""
    if isinstance(message_payload, dict):
        incoming_text = str(message_payload.get("text", ""))

    targets = _missing_targets(session.intelligence)
    reply = generate_reply(session, incoming_text, targets)

    session.messages.append(
        Message(
            sender="user",
            text=reply,
            timestamp_raw=int(datetime.now(tz=timezone.utc).timestamp() * 1000),
            timestamp=datetime.now(tz=timezone.utc),
        )
    )

    response = _build_response(session, reply)
    return JSONResponse(status_code=200, content=response)
