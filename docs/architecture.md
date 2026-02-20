# Architecture

## Components
- `src/main.py`
  - FastAPI app and endpoints (`/honeypot`, `/detect`, `/health`, `/final-output/{session_id}`).
  - Handles auth, request parsing, state updates, response composition.
- `src/state.py`
  - In-memory `SessionStore` keyed by `sessionId`.
- `src/detection.py`
  - Generic weighted scam detection and scam type classification.
- `src/extraction.py`
  - Regex-based entity extraction and merge utilities.
- `src/agent.py`
  - Autonomous adaptive response generation and agent notes.
- `src/models.py`
  - Shared message/session/intelligence data models and timestamp normalization.

## Request Lifecycle
1. Validate `x-api-key` if configured.
2. Parse payload (`sessionId`, `message`, `conversationHistory`, `metadata`).
3. Reconstruct session message timeline.
4. Run scam detection on scammer-originated text.
5. Extract and merge intelligence entities.
6. Generate adaptive honeypot reply.
7. Return evaluator-compatible response with `status` + `reply` and structured analysis fields.

## Notes
- Designed for low latency and deterministic behavior.
- Uses generic rules and extraction patterns (no hardcoded scenario strings).
- `SessionStore` is in-memory; use Redis/PostgreSQL for production persistence across replicas.
