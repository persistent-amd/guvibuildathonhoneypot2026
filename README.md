# Honeypot API

## Description
Agentic honeypot API for scam detection and intelligence extraction in multi-turn conversations.
It detects scam intent, engages scammers with a believable persona, and extracts structured intelligence such as phone numbers, bank accounts, UPI IDs, links, and emails.

## Tech Stack
- Language/Framework: Python 3.10+ with FastAPI
- Key libraries: FastAPI, Uvicorn, python-dotenv, pytest
- AI strategy: Hybrid rule-based detection + adaptive investigative response templates

## Setup Instructions
1. Clone the repository.
2. Create and activate a virtual environment.
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and set `HONEYPOT_API_KEY`.
5. Run the API:
   ```bash
   python run.py
   ```
   or
   ```bash
   uvicorn src.main:app --host 0.0.0.0 --port 8000
   ```

## API Endpoint
- URL: `https://your-deployed-url.com/honeypot`
- Method: `POST`
- Authentication: `x-api-key` header (if `HONEYPOT_API_KEY` is set)

## Request Format
```json
{
  "sessionId": "uuid-v4-string",
  "message": {
    "sender": "scammer",
    "text": "URGENT: Your account has been compromised...",
    "timestamp": "2025-02-11T10:30:00Z"
  },
  "conversationHistory": [
    {
      "sender": "scammer",
      "text": "Previous message...",
      "timestamp": 1739269800000
    },
    {
      "sender": "user",
      "text": "Your previous response...",
      "timestamp": 1739269807000
    }
  ],
  "metadata": {
    "channel": "SMS",
    "language": "English",
    "locale": "IN"
  }
}
```

## Response Format
The evaluator-critical fields are always present: `status` and `reply`.
```json
{
  "status": "success",
  "reply": "Please share your official callback number and case ID first.",
  "sessionId": "uuid-v4-string",
  "scamDetected": true,
  "scamType": "bank_fraud",
  "confidenceLevel": "high",
  "engagementMetrics": {
    "engagementDurationSeconds": 120,
    "totalMessagesExchanged": 8
  },
  "extractedIntelligence": {
    "phoneNumbers": ["+919876543210"],
    "bankAccounts": ["1234567890123456"],
    "upiIds": ["scammer.fraud@fakebank"],
    "phishingLinks": ["https://malicious-site.com"],
    "emailAddresses": [],
    "caseIds": [],
    "policyNumbers": [],
    "orderNumbers": []
  },
  "finalOutput": {
    "sessionId": "uuid-v4-string",
    "scamDetected": true,
    "totalMessagesExchanged": 8,
    "engagementDurationSeconds": 120,
    "extractedIntelligence": {
      "phoneNumbers": ["+919876543210"],
      "bankAccounts": ["1234567890123456"],
      "upiIds": ["scammer.fraud@fakebank"],
      "phishingLinks": ["https://malicious-site.com"],
      "emailAddresses": [],
      "caseIds": [],
      "policyNumbers": [],
      "orderNumbers": []
    },
    "agentNotes": "Maintained neutral human persona and probed for identifiers.",
    "scamType": "bank_fraud",
    "confidenceLevel": "high"
  }
}
```

## Approach
- Scam detection:
  - Uses weighted generic indicators (urgency, OTP requests, impersonation, payment push, suspicious links).
  - Produces score, confidence, and scam type (`bank_fraud`, `upi_fraud`, `phishing`, `social_engineering`).
- Intelligence extraction:
  - Regex-based extraction for phone numbers, bank accounts, UPI IDs, phishing links, email addresses, case/policy/order IDs.
  - Merges intelligence across all turns in a session.
- Engagement strategy:
  - Keeps a neutral, believable user persona.
  - Asks adaptive investigative follow-up questions to elicit actionable scam identifiers.
  - Avoids revealing detection to scammer.

## Test
```bash
pytest -q
```

## Quick Self-Evaluation
Use the included PowerShell script:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\self_test.ps1 -BaseUrl "http://127.0.0.1:8000" -ApiKey "your-key"
```

## Project Structure
```text
your-repo/
|-- README.md
|-- run.py
|-- requirements.txt
|-- .env.example
|-- submission_template.json
|-- sample_payload.json
|-- src/
|   |-- main.py
|   |-- agent.py
|   |-- detection.py
|   |-- extraction.py
|   |-- models.py
|   |-- state.py
|   `-- config.py
|-- tests/
|   `-- test_api.py
|-- scripts/
|   `-- self_test.ps1
`-- docs/
    `-- architecture.md
```
