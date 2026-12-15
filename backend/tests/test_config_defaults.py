from secrets import token_hex

import pytest
from pydantic import ValidationError

from app.config import Settings


def test_standard_is_the_default_and_paths_are_relative(monkeypatch):
    for key in ("APP_MODE", "APP_ENV", "UPLOAD_DIR", "SQL_ECHO"):
        monkeypatch.delenv(key, raising=False)
    settings = Settings(_env_file=None, DATABASE_URL="postgresql:///example",
                        JWT_SECRET=token_hex(32), ENCRYPTION_KEY=token_hex(32))
    assert settings.APP_MODE == "standard"
    assert settings.APP_ENV == "production"
    assert settings.UPLOAD_DIR == "var/uploads"
    assert settings.SQL_ECHO is False


@pytest.mark.parametrize("override", [{"JWT_SECRET": ""}, {"ENCRYPTION_KEY": "invalid"},
                                       {"DATABASE_URL": ""}, {"CORS_ORIGINS": "*"}])
def test_insecure_configuration_is_rejected(override):
    values = dict(DATABASE_URL="postgresql:///example", JWT_SECRET=token_hex(32),
                  ENCRYPTION_KEY=token_hex(32), APP_ENV="production") | override
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **values)
