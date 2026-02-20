from __future__ import annotations

from datetime import datetime, timezone

from src.models import SessionState


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, SessionState] = {}

    def get_or_create(self, session_id: str) -> SessionState:
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionState(
                session_id=session_id,
                created_at=datetime.now(tz=timezone.utc),
            )
        return self._sessions[session_id]

    def count(self) -> int:
        return len(self._sessions)


store = SessionStore()
