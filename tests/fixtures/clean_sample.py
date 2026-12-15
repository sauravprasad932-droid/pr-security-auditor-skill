"""Clean, properly hardened Python patterns that must produce 0 findings."""

import hashlib
import os
import secrets
import subprocess
from pathlib import Path

import requests
import yaml
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from jose import jwt

app = FastAPI()

# Credentials sourced from environment instead of hardcoded literals
SERVICE_API_KEY = os.environ.get("SERVICE_API_KEY", "")
DEBUG = False

# Safe CORS restricted to an explicit origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
)

# Documentation comment lines mentioning risky APIs must be skipped:
# Never use shell=True, eval(expr), pickle.loads(data), or verify=False.

UPLOAD_ROOT = Path("/var/uploads").resolve()


def fetch_user_safely(cursor, user_id: str):
    """Execute a parameterized query safely."""
    return cursor.execute(
        "SELECT id, email FROM users WHERE id = %s", (user_id,)
    ).fetchone()


def list_repo_status() -> str:
    """Invoke subprocess without a shell."""
    result = subprocess.run(
        ["git", "status", "--short"],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def parse_config(raw_yaml: str) -> dict:
    """Load YAML exclusively with SafeLoader."""
    first = yaml.safe_load(raw_yaml)
    second = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    return {"first": first, "second": second}


def verify_jwt(token: str, public_key: str) -> dict:
    """Decode JWT with explicit algorithm allowlist and verified signature."""
    return jwt.decode(token, public_key, algorithms=["RS256"])


def digest_sha256(payload: bytes) -> str:
    """Use SHA-256 instead of deprecated MD5 or SHA-1."""
    return hashlib.sha256(payload).hexdigest()


def check_health() -> requests.Response:
    """Enforce TLS certificate validation."""
    return requests.get("https://api.example.com/health", verify=True, timeout=5)


def generate_session_token() -> str:
    """Generate CSPRNG session token with secrets."""
    session_token = secrets.token_urlsafe(32)
    return session_token


def read_safe_upload(filename: str) -> bytes:
    """Canonicalize and enforce root boundary before reading file."""
    candidate = (UPLOAD_ROOT / filename).resolve()
    if not candidate.is_relative_to(UPLOAD_ROOT):
        raise ValueError("Invalid upload path")
    return candidate.read_bytes()
