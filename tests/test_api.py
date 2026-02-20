from __future__ import annotations

from fastapi.testclient import TestClient

from src.main import app


client = TestClient(app)


def _sample_payload(message_text: str) -> dict:
    return {
        "sessionId": "123e4567-e89b-12d3-a456-426614174000",
        "message": {
            "sender": "scammer",
            "text": message_text,
            "timestamp": "2025-02-11T10:30:00Z",
        },
        "conversationHistory": [],
        "metadata": {"channel": "SMS", "language": "English", "locale": "IN"},
    }


def test_returns_success_and_reply() -> None:
    response = client.post("/honeypot", json=_sample_payload("URGENT: share OTP now"))
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "success"
    assert isinstance(body["reply"], str)
    assert "extractedIntelligence" in body


def test_extracts_entities() -> None:
    text = (
        "Call me on +91 98765 43210, send to scammer.fraud@fakebank and use "
        "https://fake-bank-kyc.com, account 1234567890123456."
    )
    response = client.post("/honeypot", json=_sample_payload(text))
    assert response.status_code == 200

    intel = response.json()["extractedIntelligence"]
    assert intel["phoneNumbers"]
    assert intel["upiIds"]
    assert intel["phishingLinks"]
    assert intel["bankAccounts"]
