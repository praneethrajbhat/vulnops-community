"""Generic client-facing errors (P0 S18): log details server-side with an id."""
import logging
import uuid

logger = logging.getLogger("vulnops")


def logged_error(message: str, exc: BaseException = None) -> str:
    """Log exc with a fresh error id; return '<message> (error id: …)' for clients."""
    error_id = uuid.uuid4().hex[:12]
    logger.error("%s [error_id=%s]", message, error_id, exc_info=exc)
    return f"{message} (error id: {error_id})"
