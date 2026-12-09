from datetime import UTC, datetime

from ulid import ULID


def new_id() -> str:
    """Immutable, sortable 26-char ULID."""
    return str(ULID())


def utcnow() -> datetime:
    return datetime.now(UTC)
