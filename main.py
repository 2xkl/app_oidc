from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from jose import jwt
import base64
import hashlib
import time
import uuid

app = FastAPI()

with open("private.pem", "r") as key_file:
    PRIVATE_KEY = key_file.read()

with open("public.pem", "r") as f:
    PUBLIC_KEY = f.read()

PUBLIC_JWK = {
    "kty": "RSA",
    "kid": "sad-key",
    "use": "sig",
    "alg": "RS256",
    "n": "base64urlmodulus",
    "e": "AQAB"
}

USERS = {
    "root": "toor",
    "demo": "demo"
}

CLIENTS = {
    "degenerate-client": {
        "client_secret": "super-secret",
        "redirect_uris": ["http://localhost:9000/callback"]
    }
}

AUTH_CODES = {}
REFRESH_TOKENS = {}
REVOKED_TOKENS = set()
REVOKED_REFRESH_TOKENS = set()
SESSION_TOKENS = {}

@app.get("/login")
def login_form():
    return HTMLResponse("""
    <form id=\"login-form\" action=\"/login\" method=\"post\">
        <input name=\"username\" placeholder=\"Username\" />
        <input name=\"password\" type=\"password\" placeholder=\"Password\" />
        <input type=\"submit\" value=\"Log In\" />
    </form>
    <div id=\"result\"></div>
    <script>
        const form = document.getElementById("login-form");
        form.addEventListener("submit", async function(e) {
            e.preventDefault();
            const formData = new FormData(form);

            const res = await fetch("/login", {
                method: "POST",
                body: formData,
                redirect: "follow"
            });

            if (res.redirected) {
                const url = new URL(res.url);
                const tokenRes = await fetch(url.href);
                const data = await tokenRes.json();

                localStorage.setItem("access_token", data.access_token);
                document.getElementById("result").innerText = "Logged in!";
            } else {
                document.getElementById("result").innerText = "Login failed?";
            }
        });
    </script>
    """)

@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    if USERS.get(username) != password:
        raise HTTPException(status_code=401, detail="Who are you even?")
    token = uuid.uuid4().hex
    SESSION_TOKENS[token] = username
    return RedirectResponse(url=f"/authorize?token={token}&user={username}", status_code=302)

@app.get("/authorize")
def authorize(request: Request, token: str, user: str, client_id: str, scope: str = "", 
             redirect_uri: str = None):
    client = CLIENTS.get(client_id)
    if not client:
        raise HTTPException(status_code=401, detail="Unknown client")

    code_challenge = request.query_params.get("code_challenge")
    code_challenge_method = request.query_params.get("code_challenge_method", "S256")

    auth_code = uuid.uuid4().hex
    AUTH_CODES[auth_code] = {
        "user": user,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope.split(),
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method
    }

    return JSONResponse({"code": auth_code})

@app.get("/.well-known/openid-configuration")
def well_known():
    return JSONResponse({
        "issuer": "http://localhost:8000",
        "authorization_endpoint": "http://localhost:8000/authorize",
        "token_endpoint": "http://localhost:8000/token",
        "userinfo_endpoint": "http://localhost:8000/userinfo",
        "jwks_uri": "http://localhost:8000/jwks.json",
    })

@app.post("/token")
def token(grant_type: str = Form(...), code: str = Form(...),
          client_id: str = Form(...), client_secret: str = Form(...),
          code_verifier: str = Form(None)):

    if grant_type == "refresh_token":
        rt_data = REFRESH_TOKENS.get(code)
        if not rt_data or rt_data["client_id"] != client_id:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
        if code in REVOKED_REFRESH_TOKENS:
            raise HTTPException(status_code=403, detail="Refresh token has been revoked")

        now = int(time.time())
        id_token = jwt.encode({
            "sub": rt_data["user"],
            "iat": now,
            "exp": now + 3600,
            "iss": "http://localhost:8000",
            "aud": client_id,
            "scope": rt_data["scope"]
        }, PRIVATE_KEY, algorithm="RS256")

        return {
            "access_token": id_token,
            "id_token": id_token,
            "token_type": "bearer",
            "expires_in": 3600,
            "scope": " ".join(rt_data["scope"])
        }

    client = CLIENTS.get(client_id)
    if not client or client["client_secret"] != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    data = AUTH_CODES.pop(code, None)
    if not data or data["client_id"] != client_id:
        raise HTTPException(status_code=400, detail="Invalid or expired code")

    if data.get("code_challenge"):
        if not code_verifier:
            raise HTTPException(status_code=400, detail="Missing code_verifier")

        method = data.get("code_challenge_method", "S256")

        if method == "S256":
            expected_challenge = base64.urlsafe_b64encode(
                hashlib.sha256(code_verifier.encode()).digest()
            ).decode().rstrip("=")

            if expected_challenge != data["code_challenge"]:
                raise HTTPException(status_code=400, detail="Invalid code_verifier")

        elif method == "plain":
            if code_verifier != data["code_challenge"]:
                raise HTTPException(status_code=400, detail="Invalid code_verifier")

        else:
            raise HTTPException(status_code=400, detail="Unsupported code_challenge_method")

    now = int(time.time())
    scope = data.get("scope", [])

    refresh_token = uuid.uuid4().hex
    REFRESH_TOKENS[refresh_token] = {
        "user": data["user"],
        "client_id": client_id,
        "scope": scope,
        "created_at": now
    }

    id_token = jwt.encode({
        "sub": data["user"],
        "iat": now,
        "exp": now + 3600,
        "iss": "http://localhost:8000",
        "aud": client_id,
        "scope": scope
    }, PRIVATE_KEY, algorithm="RS256")

    return {
        "access_token": id_token,
        "id_token": id_token,
        "token_type": "bearer",
        "expires_in": 3600,
        "scope": " ".join(scope),
        "refresh_token": refresh_token
    }

@app.get("/jwks.json")
def jwks():
    return JSONResponse({"keys": [PUBLIC_JWK]})

@app.post("/logout")
def logout(request: Request):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    token = auth_header.split(" ")[-1]
    try:
        unverified = jwt.get_unverified_claims(token)
        decoded = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], audience=unverified["aud"])
    except Exception as e:
        print("Decode error:", str(e))
        raise HTTPException(status_code=403, detail="Token invalid or expired")


    REVOKED_TOKENS.add(token)

    for rt, data in list(REFRESH_TOKENS.items()):
        if data["user"] == decoded.get("sub") and data["client_id"] == decoded.get("aud"):
            REVOKED_REFRESH_TOKENS.add(rt)
            del REFRESH_TOKENS[rt]

    return {"message": "Token and related refresh tokens revoked. Logout successful."}

@app.get("/userinfo")
def userinfo(request: Request):
    auth_header = request.headers.get("Authorization")

    if not auth_header:
        raise HTTPException(status_code=401, detail="Missing auth header")

    token = auth_header.split(" ")[-1]

    if token in REVOKED_TOKENS:
        raise HTTPException(status_code=403, detail="Token has been revoked")

    try:
        unverified = jwt.get_unverified_claims(token)
        decoded = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], audience=unverified["aud"])
    except Exception as e:
        print("Decode error:", str(e))
        raise HTTPException(status_code=403, detail="Token invalid or expired")

    scopes = decoded.get("scope", [])
    if "read:profile" not in scopes:
        raise HTTPException(status_code=403, detail="Missing required scope: read:profile")

    return JSONResponse({"sub": decoded["sub"], "name": f"{decoded['sub'].capitalize()} User"})
