from __future__ import annotations

from dataclasses import dataclass


@dataclass
class DetectionResult:
    score: float
    detected: bool
    scam_type: str
    confidence_level: str
    red_flags: set[str]


SCAM_KEYWORDS = {
    "urgency": ["urgent", "immediately", "act fast", "right now", "limited time"],
    "credential_theft": ["otp", "pin", "cvv", "password", "verification code"],
    "account_threat": ["blocked", "suspended", "frozen", "compromised", "kyc"],
    "impersonation": ["bank", "support", "department", "officer", "agent"],
    "payment_push": ["refund", "cashback", "processing fee", "pay now", "transfer"],
}

SCAM_TYPE_HINTS = {
    "bank_fraud": ["account", "bank", "otp", "debit", "credit card"],
    "upi_fraud": ["upi", "@", "collect request", "pay", "cashback"],
    "phishing": ["http://", "https://", "www.", "link", "click", "verify now"],
}


def _clamp(value: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    return max(minimum, min(maximum, value))


def detect_scam(text: str) -> DetectionResult:
    lower = text.lower()
    score = 0.0
    red_flags: set[str] = set()

    for flag, keywords in SCAM_KEYWORDS.items():
        if any(keyword in lower for keyword in keywords):
            score += 0.18
            red_flags.add(flag)

    has_url = "http://" in lower or "https://" in lower or "www." in lower
    if has_url:
        score += 0.2
        red_flags.add("suspicious_link")

    has_upi = "@" in text and any(token in lower for token in ["upi", "pay", "collect"])
    if has_upi:
        score += 0.18
        red_flags.add("upi_request")

    if any(token in lower for token in ["share otp", "send otp", "tell otp"]):
        score += 0.22
        red_flags.add("otp_request")

    scam_type = "social_engineering"
    highest_hits = -1
    for type_name, hints in SCAM_TYPE_HINTS.items():
        hits = sum(1 for hint in hints if hint in lower)
        if hits > highest_hits:
            highest_hits = hits
            scam_type = type_name

    score = _clamp(score)
    detected = score >= 0.35

    if score >= 0.75:
        confidence = "high"
    elif score >= 0.5:
        confidence = "medium"
    else:
        confidence = "low"

    return DetectionResult(
        score=score,
        detected=detected,
        scam_type=scam_type,
        confidence_level=confidence,
        red_flags=red_flags,
    )
