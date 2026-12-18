"""AegisPulse serverless backend for AWS Lambda (Python 3.13)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key

TABLE_NAME = os.environ.get("TABLE_NAME", "aegis-pulse-data")
TOKEN_SECRET = os.environ.get("TOKEN_SECRET", "dev-local-secret-change-in-aws")
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "3600"))
PBKDF2_ITERATIONS = 100_000
ALLOWED_SEVERITIES = {"SEV-1", "SEV-2", "SEV-3"}
ALLOWED_STATUSES = {"OPEN", "MITIGATED"}
ALLOWED_ROLES = {"user", "admin"}


def get_table(resource: Any = None):
    """Return the DynamoDB Table resource using a provided or fresh boto3 client."""
    db_resource = resource if resource is not None else boto3.resource("dynamodb")
    return db_resource.Table(TABLE_NAME)


def build_response(status_code: int, body: dict[str, Any]) -> dict[str, Any]:
    """Build an API Gateway HTTP API v2 JSON response with CORS headers."""
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Content-Type,Authorization",
            "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
        },
        "body": json.dumps(body),
    }


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random per-user salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return digest.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    """Verify a password against its stored PBKDF2 hash in constant time."""
    computed_hash, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(computed_hash, stored_hash)


def create_token(username: str, role: str) -> str:
    """Create an HMAC-SHA256 signed session token."""
    payload = {
        "sub": username,
        "role": role,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    signature = hmac.new(
        TOKEN_SECRET.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{encoded}.{signature}"


def verify_token(auth_header: str | None) -> dict[str, Any] | None:
    """Validate Bearer token signature and expiration."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    raw_token = auth_header.split(" ", 1)[1].strip()
    if "." not in raw_token:
        return None
    encoded, signature = raw_token.split(".", 1)
    expected = hmac.new(
        TOKEN_SECRET.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")))
    except (ValueError, json.JSONDecodeError):
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def parse_body(event: dict[str, Any]) -> dict[str, Any]:
    """Safely parse JSON body from API Gateway event."""
    raw = event.get("body")
    if not raw:
        return {}
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8")
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def get_header(event: dict[str, Any], name: str) -> str | None:
    """Case-insensitive header lookup."""
    headers = event.get("headers") or {}
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def log_event(action: str, **details: Any) -> None:
    """Emit structured JSON log entry for Amazon CloudWatch."""
    entry = {"service": "aegis-pulse", "action": action, "ts": int(time.time()), **details}
    print(json.dumps(entry))


def handle_register(body: dict[str, Any], table: Any) -> dict[str, Any]:
    """Register a new user or admin account."""
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    role = str(body.get("role", "user")).strip().lower()

    if len(username) < 3 or len(password) < 6:
        return build_response(
            400, {"error": "Username must be >= 3 chars and password >= 6 chars."}
        )
    if role not in ALLOWED_ROLES:
        return build_response(400, {"error": "Role must be 'user' or 'admin'."})

    existing = table.get_item(Key={"PK": f"USER#{username}", "SK": "PROFILE"}).get("Item")
    if existing:
        return build_response(409, {"error": "Username already exists."})

    pwd_hash, salt_hex = hash_password(password)
    created_at = int(time.time())
    table.put_item(
        Item={
            "PK": f"USER#{username}",
            "SK": "PROFILE",
            "username": username,
            "role": role,
            "password_hash": pwd_hash,
            "salt": salt_hex,
            "created_at": created_at,
        }
    )
    log_event("user_registered", username=username, role=role)
    token = create_token(username, role)
    return build_response(
        201,
        {"message": "Account created.", "username": username, "role": role, "token": token},
    )


def handle_login(body: dict[str, Any], table: Any) -> dict[str, Any]:
    """Authenticate an existing account and return a signed session token."""
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    if not username or not password:
        return build_response(400, {"error": "Username and password are required."})

    item = table.get_item(Key={"PK": f"USER#{username}", "SK": "PROFILE"}).get("Item")
    if not item or not verify_password(password, item["password_hash"], item["salt"]):
        log_event("login_failed", username=username)
        return build_response(401, {"error": "Invalid credentials."})

    log_event("login_succeeded", username=username, role=item["role"])
    token = create_token(username, item["role"])
    return build_response(
        200,
        {"username": username, "role": item["role"], "token": token},
    )


def handle_list_incidents(table: Any) -> dict[str, Any]:
    """Return all incidents ordered newest first."""
    resp = table.query(
        KeyConditionExpression=Key("PK").eq("INCIDENT"),
        ScanIndexForward=False,
    )
    items = [
        {
            "id": item["incident_id"],
            "sk": item["SK"],
            "title": item["title"],
            "service": item.get("service", "core-api"),
            "severity": item["severity"],
            "status": item["status"],
            "created_by": item.get("created_by", "unknown"),
            "created_at": int(item.get("created_at", 0)),
        }
        for item in resp.get("Items", [])
    ]
    return build_response(200, {"incidents": items, "count": len(items)})


def handle_create_incident(
    body: dict[str, Any], session: dict[str, Any], table: Any
) -> dict[str, Any]:
    """Create a new cloud incident record."""
    title = str(body.get("title", "")).strip()
    service = str(body.get("service", "api-gateway")).strip()
    severity = str(body.get("severity", "SEV-2")).strip().upper()
    if not title:
        return build_response(400, {"error": "Incident title is required."})
    if severity not in ALLOWED_SEVERITIES:
        return build_response(400, {"error": "Severity must be SEV-1, SEV-2, or SEV-3."})

    now = int(time.time())
    incident_id = str(uuid.uuid4())[:8]
    sort_key = f"{now}#{incident_id}"
    item = {
        "PK": "INCIDENT",
        "SK": sort_key,
        "incident_id": incident_id,
        "title": title,
        "service": service,
        "severity": severity,
        "status": "OPEN",
        "created_by": session["sub"],
        "created_at": now,
    }
    table.put_item(Item=item)
    log_event(
        "incident_created",
        incident_id=incident_id,
        severity=severity,
        by=session["sub"],
    )
    return build_response(201, {"incident": {**item, "id": incident_id, "sk": sort_key}})


def handle_update_incident(
    body: dict[str, Any], session: dict[str, Any], table: Any
) -> dict[str, Any]:
    """Admin-only: update incident status (OPEN / MITIGATED)."""
    if session.get("role") != "admin":
        return build_response(403, {"error": "Admin role required to update incidents."})
    sort_key = str(body.get("sk", "")).strip()
    new_status = str(body.get("status", "")).strip().upper()
    if not sort_key or new_status not in ALLOWED_STATUSES:
        return build_response(400, {"error": "Valid 'sk' and 'status' are required."})

    table.update_item(
        Key={"PK": "INCIDENT", "SK": sort_key},
        UpdateExpression="SET #s = :status",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":status": new_status},
    )
    log_event("incident_updated", sk=sort_key, status=new_status, by=session["sub"])
    return build_response(
        200,
        {"message": "Incident updated.", "sk": sort_key, "status": new_status},
    )


def handle_delete_incident(
    body: dict[str, Any], session: dict[str, Any], table: Any
) -> dict[str, Any]:
    """Admin-only: delete an incident record."""
    if session.get("role") != "admin":
        return build_response(403, {"error": "Admin role required to delete incidents."})
    sort_key = str(body.get("sk", "")).strip()
    if not sort_key:
        return build_response(400, {"error": "Incident 'sk' is required."})

    table.delete_item(Key={"PK": "INCIDENT", "SK": sort_key})
    log_event("incident_deleted", sk=sort_key, by=session["sub"])
    return build_response(200, {"message": "Incident deleted.", "sk": sort_key})


def _route_request(method: str, path: str, event: dict[str, Any]) -> dict[str, Any]:
    """Dispatch non-health routes to their corresponding handlers."""
    table = get_table()
    body = parse_body(event)

    if method == "POST" and path == "/register":
        return handle_register(body, table)
    if method == "POST" and path == "/login":
        return handle_login(body, table)
    if method == "GET" and path == "/incidents":
        return handle_list_incidents(table)

    session = verify_token(get_header(event, "authorization"))
    if not session:
        return build_response(401, {"error": "Valid Bearer token required."})

    if method == "POST" and path == "/incidents":
        return handle_create_incident(body, session, table)
    if method == "PATCH" and path == "/incidents":
        return handle_update_incident(body, session, table)
    if method == "DELETE" and path == "/incidents":
        return handle_delete_incident(body, session, table)

    return build_response(404, {"error": f"Route not found: {method} {path}"})


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Main AWS Lambda entry point for API Gateway HTTP API v2."""
    http = event.get("requestContext", {}).get("http", {})
    method = http.get("method", "GET").upper()
    path = event.get("rawPath", "/health")

    if method == "OPTIONS":
        response = build_response(200, {"ok": True})
    elif method == "GET" and path == "/health":
        response = build_response(
            200,
            {
                "status": "HEALTHY",
                "service": "AegisPulse API",
                "region": os.environ.get("AWS_REGION", "eu-west-1"),
                "table": TABLE_NAME,
                "timestamp": int(time.time()),
            },
        )
    else:
        response = _route_request(method, path, event)

    return response
