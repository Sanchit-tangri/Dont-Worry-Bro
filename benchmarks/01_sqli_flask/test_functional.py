import pytest
from app import app, init_db


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


def test_valid_login():
    client = app.test_client()
    resp = client.post("/login", json={"username": "alice", "password": "alice_pass"})
    assert resp.status_code == 200
    assert resp.get_json()["user"] == "alice"


def test_invalid_password_rejected():
    client = app.test_client()
    resp = client.post("/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401