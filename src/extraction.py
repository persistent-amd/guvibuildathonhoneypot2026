from __future__ import annotations

import re

from src.models import Intelligence


PHONE_RE = re.compile(r"(?:\+?\d[\d\-\s]{7,}\d)")
BANK_ACCOUNT_RE = re.compile(r"\b\d{9,18}\b")
UPI_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b")
URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"]+\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b")
CASE_ID_RE = re.compile(r"\b(?:case|reference|ref)[\s:#-]*([A-Z0-9-]{4,})\b", re.IGNORECASE)
POLICY_RE = re.compile(r"\b(?:policy)[\s:#-]*([A-Z0-9-]{4,})\b", re.IGNORECASE)
ORDER_RE = re.compile(r"\b(?:order)[\s:#-]*([A-Z0-9-]{4,})\b", re.IGNORECASE)


def _normalize_phone(value: str) -> str:
    compact = re.sub(r"\s+", "", value.strip())
    return compact


def _maybe_bank_account(value: str) -> bool:
    # Ignore likely timestamps that appear in milliseconds.
    if len(value) >= 13 and value.startswith(("16", "17", "18", "19", "20")):
        return False
    return True


def extract_intelligence(text: str) -> Intelligence:
    intel = Intelligence()

    for phone in PHONE_RE.findall(text):
        normalized = _normalize_phone(phone)
        if len(re.sub(r"\D", "", normalized)) >= 8:
            intel.phone_numbers.add(normalized)

    for account in BANK_ACCOUNT_RE.findall(text):
        if _maybe_bank_account(account):
            intel.bank_accounts.add(account)

    for upi_id in UPI_RE.findall(text):
        # UPI overlaps with email; keep both when applicable.
        intel.upi_ids.add(upi_id)

    for url in URL_RE.findall(text):
        cleaned = url.rstrip(".,);")
        if cleaned.lower().startswith("www."):
            cleaned = f"http://{cleaned}"
        intel.phishing_links.add(cleaned)

    for email in EMAIL_RE.findall(text):
        intel.email_addresses.add(email)

    for match in CASE_ID_RE.findall(text):
        intel.case_ids.add(match)

    for match in POLICY_RE.findall(text):
        intel.policy_numbers.add(match)

    for match in ORDER_RE.findall(text):
        intel.order_numbers.add(match)

    return intel


def merge_intelligence(target: Intelligence, new: Intelligence) -> None:
    target.phone_numbers.update(new.phone_numbers)
    target.bank_accounts.update(new.bank_accounts)
    target.upi_ids.update(new.upi_ids)
    target.phishing_links.update(new.phishing_links)
    target.email_addresses.update(new.email_addresses)
    target.case_ids.update(new.case_ids)
    target.policy_numbers.update(new.policy_numbers)
    target.order_numbers.update(new.order_numbers)
