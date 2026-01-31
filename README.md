# OIDC Provider - FastAPI

Custom OpenID Connect / OAuth 2.0 authorization server built with FastAPI. Implements the full auth code flow with PKCE, token refresh, revocation, and JWKS discovery.

## Features

- OpenID Connect Discovery (`/.well-known/openid-configuration`)
- Authorization Code flow with PKCE (S256 + plain)
- JWT access and ID tokens (RS256)
- JWKS endpoint (`/jwks.json`)
- Token refresh via `refresh_token` grant
- Token revocation / logout
- UserInfo endpoint with scope validation (`read:profile`)
- HTML login form with JS client

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/.well-known/openid-configuration` | OIDC discovery document |
| GET | `/login` | HTML login form |
| POST | `/login` | Authenticate user, get session |
| GET | `/authorize` | Authorization endpoint (returns auth code) |
| POST | `/token` | Exchange code for tokens |
| GET | `/jwks.json` | JSON Web Key Set |
| GET | `/userinfo` | User profile (requires `read:profile` scope) |
| POST | `/logout` | Revoke access + refresh tokens |

## Setup

### 1. Generate RSA keys

```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

### 2. Run with Docker

```bash
docker build -t oidc-provider .
docker run -v $(pwd)/private.pem:/app/private.pem:ro -p 8000:8000 oidc-provider
```

### 3. Run locally

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

## Default Credentials

| User | Password |
|------|----------|
| root | toor |
| demo | demo |

**Client:** `degenerate-client` / `super-secret` (redirect: `http://localhost:9000/callback`)

## Project Structure

```
main.py              # OIDC provider (all endpoints)
test_oidc.py         # Tests
requirements.txt     # FastAPI, python-jose, uvicorn
Dockerfile           # Container image
```

## Tech Stack

- Python 3 + FastAPI
- python-jose (JWT signing/verification)
- RS256 asymmetric keys
