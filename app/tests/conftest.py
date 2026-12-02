import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app import create_app  # noqa: E402


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DB_PATH": str(tmp_path / "t.db"),
                       "SECRET_KEY": "test"})


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client):
    with client.session_transaction() as s:
        s["csrf"] = "tok"
    return "tok"


def login(client, user="alice", pwd="alice-demo"):
    r = client.post("/login", data={"username": user, "password": pwd,
                                    "csrf_token": csrf(client)})
    csrf(client)  # login clears the session: give it a token again
    return r
