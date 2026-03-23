import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import importlib
import pytest
from fastapi.testclient import TestClient

TEST_DB_FILENAME = "identity_api_test.sqlite3"


def load_fresh_app(db_path: str):
    """
    Load app with a fresh DB path by setting env var before importing/reloading modules.
    """
    os.environ["IDENTITY_API_DB"] = db_path

    for mod in ["app.main", "app.db"]:
        if mod in sys.modules:
            del sys.modules[mod]

    import app.main
    import app.db

    importlib.reload(app.db)
    importlib.reload(app.main)

    app.db.init_db()

    try:
        app.main._RATE_BUCKETS.clear()
    except Exception:
        pass

    return app.main.app


@pytest.fixture()
def client(tmp_path: Path):
    db_path = str(tmp_path / TEST_DB_FILENAME)
    app = load_fresh_app(db_path)
    return TestClient(app)


def register_user(client: TestClient, email="demo@example.com", password="Password123!", display_name="Demo"):
    r = client.post("/auth/register", json={"email": email, "password": password, "display_name": display_name})
    assert r.status_code == 201, r.text
    return r.json()["user_id"]


def login_user(client: TestClient, email="demo@example.com", password="Password123!"):
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return token


def auth_headers(token: str):
    return {"Authorization": f"Bearer {token}"}


def test_register_and_login_success(client: TestClient):
    register_user(client, email="u1@example.com", password="Password123!", display_name="U1")
    token = login_user(client, email="u1@example.com", password="Password123!")
    assert isinstance(token, str) and len(token) > 10


def test_create_identity_and_preferred_name_with_locale(client: TestClient):
    register_user(client, email="u2@example.com", password="Password123!", display_name="U2")
    token = login_user(client, email="u2@example.com", password="Password123!")

    identity_payload = {
        "contexts": {
            "legal": "Alexandra Jane Smith",
            "professional": "Alex Smith",
            "casual": "Alex"
        },
        "i18n": {
            "ja-JP": {
                "professional": "スミス・アレックス",
                "casual": "アレックス"
            }
        },
        "is_public": False,
        "profile": {
            "pronouns": "they/them",
            "public_bio": "Example user",
            "website": "https://example.com",
            "avatar_url": "https://example.com/avatar.png"
        }
    }

    r = client.post("/identities", json=identity_payload, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    ident = r.json()
    identity_id = ident["id"]

    r2 = client.get(f"/identities/{identity_id}/preferred-name", params={"context": "professional"}, headers=auth_headers(token))
    assert r2.status_code == 200, r2.text
    assert r2.json()["preferred_name"] == "Alex Smith"
    assert r2.json()["locale_used"] is None

    r3 = client.get(
        f"/identities/{identity_id}/preferred-name",
        params={"context": "professional"},
        headers={**auth_headers(token), "Accept-Language": "ja-JP"},
    )
    assert r3.status_code == 200, r3.text
    assert r3.json()["preferred_name"] == "スミス・アレックス"
    assert r3.json()["locale_used"] == "ja-JP"

    r4 = client.get(
        f"/identities/{identity_id}/preferred-name",
        params={"context": "unknowncontext"},
        headers=auth_headers(token),
    )
    assert r4.status_code == 422, r4.text


def test_sharing_token_and_access(client: TestClient):
    register_user(client, email="u3@example.com", password="Password123!", display_name="U3")
    token = login_user(client, email="u3@example.com", password="Password123!")

    r = client.post(
        "/identities",
        json={
            "contexts": {"professional": "Alex Smith", "casual": "Alex"},
            "i18n": {"ja-JP": {"professional": "スミス・アレックス"}},
            "is_public": False,
            "profile": {"label": "Work profile"}
        },
        headers=auth_headers(token),
    )
    assert r.status_code == 201, r.text
    identity_id = r.json()["id"]

    r2 = client.post(
        f"/identities/{identity_id}/shares",
        json={"context": "professional", "expires_in_hours": 24},
        headers=auth_headers(token),
    )
    assert r2.status_code == 200, r2.text
    share_token = r2.json()["token"]

    r3 = client.get(f"/share/{share_token}")
    assert r3.status_code == 200, r3.text
    assert r3.json()["context"] == "professional"
    assert r3.json()["value"] == "Alex Smith"


def test_ownership_enforced(client: TestClient):
    # user A
    register_user(client, email="a@example.com", password="Password123!", display_name="A")
    token_a = login_user(client, email="a@example.com", password="Password123!")
    r = client.post(
        "/identities",
        json={"contexts": {"professional": "A Name"}, "i18n": None, "is_public": False, "profile": None},
        headers=auth_headers(token_a),
    )
    assert r.status_code == 201, r.text
    identity_id = r.json()["id"]

    # user B
    register_user(client, email="b@example.com", password="Password123!", display_name="B")
    token_b = login_user(client, email="b@example.com", password="Password123!")

    r2 = client.get(f"/identities/{identity_id}", headers=auth_headers(token_b))
    assert r2.status_code == 404, r2.text


def test_rate_limit_login(client: TestClient):

    register_user(client, email="rl@example.com", password="Password123!", display_name="RateLimit")

    for i in range(5):
        r = client.post("/auth/login", json={"email": "rl@example.com", "password": "WrongPassword!"})
        assert r.status_code == 401, r.text

    r6 = client.post("/auth/login", json={"email": "rl@example.com", "password": "WrongPassword!"})
    assert r6.status_code == 429, r6.text