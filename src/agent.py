from __future__ import annotations

from src.models import SessionState


INVESTIGATIVE_QUESTIONS = [
    "I want to verify this. Please share your full name, employee ID, and official department.",
    "Can you share your callback number and official helpline so I can confirm this on record?",
    "Please provide the complaint or case ID generated for this issue.",
    "What is the exact branch address and official website handling this case?",
    "If this is a refund workflow, share the destination account or UPI where funds are being routed.",
    "Please share your supervisor email and ticket reference for compliance.",
]

SAFE_STALL_RESPONSES = [
    "I am in a meeting right now. Please explain what exactly happened to my account.",
    "I have not received this alert before. What verification is required from your side?",
    "Thanks for informing me. Please send the official process step by step.",
]


def _pick_by_turn(options: list[str], turn_count: int, seed: int) -> str:
    index = (turn_count + seed) % len(options)
    return options[index]


def generate_reply(
    session: SessionState,
    last_message_text: str,
    missing_targets: list[str],
) -> str:
    turn_count = len(session.messages)
    seed = sum(ord(ch) for ch in session.session_id) % 97

    if not session.scam_detected:
        return _pick_by_turn(SAFE_STALL_RESPONSES, turn_count, seed)

    if "otp" in last_message_text.lower():
        return "I cannot access messages on this device right now. Can you confirm your official callback number and case ID first?"

    if missing_targets:
        target = missing_targets[0]
        if target == "phoneNumbers":
            return "Please share a direct number where your fraud team can be reached for verification."
        if target == "bankAccounts":
            return "For audit, which account number is this case linked to?"
        if target == "upiIds":
            return "Please share the UPI handle involved in this transaction so I can check it."
        if target == "phishingLinks":
            return "Send me the exact verification link you want me to use."
        if target == "emailAddresses":
            return "Please provide your official email address so I can cross-check this request."
        if target == "caseIds":
            return "Can you send the case or reference ID generated for this complaint?"

    return _pick_by_turn(INVESTIGATIVE_QUESTIONS, turn_count, seed)


def build_agent_notes(session: SessionState) -> str:
    flags = ", ".join(sorted(session.red_flags)) if session.red_flags else "none"
    return (
        f"Maintained neutral human persona, continued engagement, and probed for identifiers. "
        f"Observed red flags: {flags}. Scam score: {session.scam_score:.2f}."
    )
