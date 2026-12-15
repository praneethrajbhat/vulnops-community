"""SQL statements and their parameters are not logged unless SQL_ECHO is set."""
from app.config import Settings


def test_sql_echo_is_opt_in(monkeypatch):
    monkeypatch.delenv("SQL_ECHO", raising=False)
    s = Settings(APP_ENV="development")
    assert s.SQL_ECHO is False
    from app import database
    assert database.engine.echo is False
