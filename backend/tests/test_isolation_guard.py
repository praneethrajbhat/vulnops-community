"""A test run requires its own private socket and filesystem paths."""
import os
from types import SimpleNamespace

from tests._guard import PATH_SETTINGS, database_url_problems, sandbox_problems, settings_problems, test_root as root_path


def test_disposable_settings_work():
    root = root_path()
    redis = f"redis+socket://{root}/run/redis.sock"
    settings = SimpleNamespace(DATABASE_URL=os.environ["TEST_DATABASE_URL"], CELERY_BROKER_URL=redis,
                               CELERY_RESULT_BACKEND=redis, **{key: str(root / "data") for key in PATH_SETTINGS})
    assert settings_problems(settings) == []
    settings.CELERY_RESULT_BACKEND = "redis://localhost:6379/1"
    settings.NOTES_DIR = str(root.parent / "unrelated")
    assert len(settings_problems(settings)) == 2


def test_non_sandbox_targets_are_rejected():
    assert database_url_problems("postgresql://vulnops_test@localhost/vulnops_test")
    assert database_url_problems("postgresql://vulnops_test@/vulnops_test?host=/run/postgresql")
    assert database_url_problems(os.environ["TEST_DATABASE_URL"] + "&service=default")
    assert sandbox_problems({})
    assert sandbox_problems(os.environ) == []
