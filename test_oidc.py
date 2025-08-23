import requests

BASE = "http://localhost:8000"
CLIENT_ID = "degenerate-client"
CLIENT_SECRET = "super-secret"

def get_token(scope):
    # Step 1: Get authorization code
    r = requests.get(f"{BASE}/authorize", params={
        "token": "dummy",
        "user": "demo",
        "client_id": CLIENT_ID,
        "scope": scope
    })
    assert r.status_code == 200
    code = r.json()["code"]

    # Step 2: Exchange for token
    r2 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET
    })
    assert r2.status_code == 200
    return r2.json()["access_token"]

def test_userinfo_with_scope():
    token = get_token("read:profile")
    r = requests.get(f"{BASE}/userinfo", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["sub"] == "demo"

def test_userinfo_missing_scope():
    token = get_token("write:stuff")
    r = requests.get(f"{BASE}/userinfo", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    assert "Missing required scope" in r.text

def test_userinfo_with_multiple_scopes():
    token = get_token("read:profile write:stuff")
    r = requests.get(f"{BASE}/userinfo", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200

def test_reuse_auth_code():
    r = requests.get(f"{BASE}/authorize", params={
        "token": "dummy",
        "user": "demo",
        "client_id": CLIENT_ID,
        "scope": "read:profile"
    })
    assert r.status_code == 200
    code = r.json()["code"]

    # First use
    r2 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET
    })
    assert r2.status_code == 200

    # Try to reuse code (should be popped from storage)
    r3 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET
    })
    assert r3.status_code == 400
    assert "Invalid or expired code" in r3.text

def test_logout_and_token_block():
    token = get_token("read:profile")

    r = requests.post(f"{BASE}/logout", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200

    r2 = requests.get(f"{BASE}/userinfo", headers={"Authorization": f"Bearer {token}"})
    assert r2.status_code == 403
    assert "revoked" in r2.text
