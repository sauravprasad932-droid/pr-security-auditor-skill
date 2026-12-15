"""Synthetic vulnerable Python fixtures for testing SEC-001 through SEC-015."""

import hashlib
import os
import pickle
import random
import subprocess

import requests
import yaml
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from jose import jwt

app = FastAPI()

# SEC-001: Hardcoded API key (synthetic dummy format safe for git push)
OPENAI_API_KEY = "sk-testfake000000000000000000000000000000"

# SEC-002: Hardcoded private key block (synthetic test marker)
DUMMY_PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "FAKE_TEST_MATERIAL_NOT_A_REAL_KEY\n"
    "-----END RSA PRIVATE KEY-----"
)

# SEC-011: Wildcard CORS with credentials across multiline middleware call
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
)

# SEC-012: Debug mode enabled
DEBUG = True


def fetch_user_row(cursor, email: str):
    # SEC-003: SQL interpolation via f-string
    return cursor.execute(f"SELECT * FROM users WHERE email = '{email}'").fetchone()


def run_admin_tool(hostname: str):
    # SEC-004: Shell command execution
    subprocess.run(f"ping -c 1 {hostname}", shell=True, check=False)
    os.system(f"echo {hostname}")


def parse_untrusted(raw_bytes: bytes, raw_yaml: str):
    # SEC-005: Unsafe deserialization
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml, Loader=yaml.Loader)
    return obj, cfg


def evaluate_rule(expr: str):
    # SEC-006: Dynamic code execution
    return eval(expr)


def decode_unverified_jwt(token: str, secret: str):
    # SEC-007: Insecure JWT verification disabled
    claims = jwt.decode(token, options={"verify_signature": False})
    alt = jwt.decode(token, secret, algorithms=["none"])
    return claims, alt


def weak_digest(password: str) -> str:
    # SEC-008: Weak hash algorithm
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def fetch_internal_status(url: str):
    # SEC-009: Disabled TLS verification
    return requests.get(url, verify=False, timeout=5)


def generate_otp() -> str:
    # SEC-013: Insecure PRNG for security token
    otp_code = "".join(random.choice("0123456789") for _ in range(6))
    return otp_code


def proxy_webhook(request):
    # SEC-014: SSRF via unvalidated request URL
    return requests.get(request.args["webhook_url"], timeout=5)


def download_upload(request):
    # SEC-015: Path traversal via unvalidated request filename
    with open(os.path.join("/var/uploads", request.args["filename"]), "rb") as handle:
        return handle.read()


def start_dev_server(flask_app):
    # SEC-012: Debug server runner
    flask_app.run(host="0.0.0.0", port=5000, debug=True)
