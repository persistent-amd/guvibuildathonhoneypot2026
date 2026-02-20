from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None

    if isinstance(value, (int, float)):
        # Evaluator examples use epoch time in ms for history.
        if value > 1_000_000_000_000:
            return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
        return datetime.fromtimestamp(float(value), tz=timezone.utc)

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None

        if raw.isdigit():
            numeric = int(raw)
            return parse_timestamp(numeric)

        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None

    return None


@dataclass
class Message:
    sender: str
    text: str
    timestamp_raw: Any = None
    timestamp: datetime | None = None

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "Message":
        sender = str(payload.get("sender", "unknown")).strip().lower()
        text = str(payload.get("text", "")).strip()
        timestamp_raw = payload.get("timestamp")
        return cls(
            sender=sender,
            text=text,
            timestamp_raw=timestamp_raw,
            timestamp=parse_timestamp(timestamp_raw),
        )


@dataclass
class Intelligence:
    phone_numbers: set[str] = field(default_factory=set)
    bank_accounts: set[str] = field(default_factory=set)
    upi_ids: set[str] = field(default_factory=set)
    phishing_links: set[str] = field(default_factory=set)
    email_addresses: set[str] = field(default_factory=set)
    case_ids: set[str] = field(default_factory=set)
    policy_numbers: set[str] = field(default_factory=set)
    order_numbers: set[str] = field(default_factory=set)

    def to_payload(self) -> dict[str, list[str]]:
        return {
            "phoneNumbers": sorted(self.phone_numbers),
            "bankAccounts": sorted(self.bank_accounts),
            "upiIds": sorted(self.upi_ids),
            "phishingLinks": sorted(self.phishing_links),
            "emailAddresses": sorted(self.email_addresses),
            "caseIds": sorted(self.case_ids),
            "policyNumbers": sorted(self.policy_numbers),
            "orderNumbers": sorted(self.order_numbers),
        }


@dataclass
class SessionState:
    session_id: str
    created_at: datetime
    scam_detected: bool = False
    scam_score: float = 0.0
    scam_type: str = "unknown"
    confidence_level: str = "low"
    messages: list[Message] = field(default_factory=list)
    intelligence: Intelligence = field(default_factory=Intelligence)
    red_flags: set[str] = field(default_factory=set)

    def append_message(self, message: Message) -> None:
        self.messages.append(message)

