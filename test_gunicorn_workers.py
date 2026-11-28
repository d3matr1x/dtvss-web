"""Tests for gunicorn_workers.gunicorn_worker_count (rate-limit guard input)."""
import pytest

from gunicorn_workers import gunicorn_worker_count

GUNI = "/app/.venv/bin/gunicorn"


@pytest.mark.parametrize("argv,expected", [
    # The exact railway.toml startCommand
    ([GUNI, "app:app", "--bind", "0.0.0.0:8080", "--workers", "4", "--timeout", "30"], 4),
    ([GUNI, "app:app", "-w", "3"], 3),
    ([GUNI, "app:app", "-w2"], 2),
    ([GUNI, "app:app", "--workers=6"], 6),
    ([GUNI, "app:app", "--workers", "2", "--workers", "5"], 5),  # last wins
    ([GUNI, "app:app", "--bind", "0.0.0.0:8080"], 1),             # Procfile: default
    ([GUNI, "app:app", "--workers"], 1),                           # dangling flag
    ([GUNI, "app:app", "--workers", "lots"], 1),                   # junk value
    ([GUNI, "app:app", "--workers", "0"], 1),                      # floor at 1
])
def test_argv(argv, expected):
    assert gunicorn_worker_count(argv, env={}) == expected


def test_not_gunicorn_ignores_argv():
    # e.g. pytest or `python app.py` with an unrelated -w flag
    assert gunicorn_worker_count(["pytest", "-w", "8"], env={}) == 1


def test_gunicorn_cmd_args_env():
    assert gunicorn_worker_count([GUNI, "app:app"],
                                 env={"GUNICORN_CMD_ARGS": "--bind :8080 --workers 3"}) == 3


def test_cli_beats_gunicorn_cmd_args():
    assert gunicorn_worker_count([GUNI, "app:app", "-w", "2"],
                                 env={"GUNICORN_CMD_ARGS": "--workers 7"}) == 2


def test_web_concurrency_fallback():
    assert gunicorn_worker_count([GUNI, "app:app"], env={"WEB_CONCURRENCY": "4"}) == 4
    assert gunicorn_worker_count([GUNI, "app:app"], env={"WEB_CONCURRENCY": "x"}) == 1
