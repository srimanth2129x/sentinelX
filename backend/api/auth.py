"""
Authentication & Authorization Module
=====================================
Provides JWT token generation, role-based route protection, and device-specific
sensor token validation for the SentinelTwin platform.
"""
import hmac
import hashlib
import logging
import jwt
from functools import wraps
from datetime import datetime, timezone, timedelta
from flask import request, jsonify, current_app, g
from backend.config import config
from backend.database.db import get_conn

logger = logging.getLogger(__name__)


def _set_current_user(user_payload: dict) -> None:
    """Stores the authenticated principal on both Flask's `g` and `request`."""
    g.current_user = user_payload
    setattr(request, "current_user", user_payload)


def generate_jwt(user_id: int, username: str, role: str) -> str:
    """Generates an HMAC-SHA256 signed JWT for authenticated console users."""
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=config.JWT_EXPIRATION_HOURS)
    }
    return jwt.encode(payload, config.SECRET_KEY, algorithm="HS256")


def _extract_bearer_token() -> str | None:
    """Extracts a Bearer token from the Authorization header if present."""
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return None


def _decode_jwt_payload(token: str):
    """Decodes and validates a JWT, returning `(payload, error_response)`."""
    try:
        return jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"]), None
    except jwt.ExpiredSignatureError:
        return None, (jsonify({"error": "Unauthorized: Authentication token has expired"}), 401)
    except jwt.InvalidTokenError:
        return None, (jsonify({"error": "Unauthorized: Invalid authentication token"}), 401)


def require_auth(allowed_roles=None):
    """
    Decorator requiring an authenticated JWT Bearer token.
    Validates token signature and checks role against `allowed_roles`.
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if request.method == "OPTIONS":
                return f(*args, **kwargs)

            token = _extract_bearer_token()
            if not token:
                return jsonify({"error": "Unauthorized: Missing or malformed Authorization header"}), 401

            payload, err_resp = _decode_jwt_payload(token)
            if err_resp or payload is None:
                return err_resp or (jsonify({"error": "Unauthorized: Invalid authentication token"}), 401)
            _set_current_user(payload)

            if allowed_roles and payload.get("role") not in allowed_roles:
                return jsonify({"error": f"Forbidden: Insufficient privileges. Required role in {allowed_roles}"}), 403

            return f(*args, **kwargs)
        return wrapper
    return decorator


def _authenticate_sensor_jwt():
    """Checks optional Bearer JWT on sensor-or-admin endpoints. Returns `(handled, response)`."""
    token = _extract_bearer_token()
    if not token:
        return False, None
    payload, err_resp = _decode_jwt_payload(token)
    if err_resp or payload is None:
        return True, (jsonify({"error": "Unauthorized: Invalid or expired authentication token"}), 401)
    if payload.get("role") in ("Administrator", "Sensor"):
        _set_current_user(payload)
        return True, None
    return True, (jsonify({"error": "Forbidden: Insufficient privileges"}), 403)


def _extract_sensor_identity():
    """Extracts `(sensor_token, device_id, error_response)` and blocks cross-device impersonation."""
    sensor_token = request.headers.get("X-Sensor-Token", "").strip()
    header_device_id = request.headers.get("X-Device-Id", "").strip()
    body_device_id = ""

    if request.is_json:
        data = request.get_json(silent=True) or {}
        if isinstance(data, dict):
            body_device_id = str(data.get("device_id", "")).strip()

    if header_device_id and body_device_id and header_device_id != body_device_id:
        return None, None, (jsonify({"error": "Forbidden: X-Device-Id must match body device_id"}), 403)

    device_id = header_device_id or body_device_id
    if not sensor_token:
        return None, None, (jsonify({"error": "Unauthorized: Valid Sensor Token or Admin JWT required"}), 401)
    return sensor_token, device_id, None


def _get_target_db_path():
    try:
        return current_app.config.get("DB_PATH", None)
    except Exception:
        return None


def _matches_universal_sensor_token(sensor_token: str) -> bool:
    return bool(config.SENSOR_TOKEN and hmac.compare_digest(sensor_token, config.SENSOR_TOKEN))


def _verify_registered_device(device_id: str, sensor_token: str, target_db):
    """
    Verifies a registered device's token hash and status.
    Returns `(found_device, authorized, error_response)`.
    """
    try:
        with get_conn(target_db) as conn:
            row = conn.execute(
                "SELECT id, auth_status, sensor_token_hash FROM devices WHERE id = ?",
                (device_id,)
            ).fetchone()
    except Exception:
        logger.exception("Sensor authentication error")
        return True, False, (jsonify({"error": "Unauthorized: Sensor authentication unavailable"}), 401)

    if not row:
        return False, False, None

    stored_hash = str(row["sensor_token_hash"] or "").strip()
    incoming_hash = hashlib.sha256(sensor_token.encode("utf-8")).hexdigest()
    if stored_hash:
        token_ok = hmac.compare_digest(incoming_hash, stored_hash) or _matches_universal_sensor_token(sensor_token)
        if not token_ok:
            return True, False, (jsonify({"error": "Unauthorized: Invalid sensor token for this device"}), 401)
        auth_status = str(row["auth_status"] or "AUTHORIZED").upper()
        if auth_status == "REVOKED":
            return True, False, (jsonify({"error": "Forbidden: Device telemetry access is REVOKED"}), 403)
        if auth_status == "PENDING":
            return True, False, (jsonify({"error": "Forbidden: Device registration is PENDING approval"}), 403)
        _set_current_user({"role": "Sensor", "username": device_id, "device_id": device_id})
        return True, True, None

    if _matches_universal_sensor_token(sensor_token):
        _set_current_user({"role": "Sensor", "username": device_id, "device_id": device_id})
        return True, True, None
    return True, False, (jsonify({"error": "Unauthorized: Invalid sensor token"}), 401)


def require_sensor_or_admin():
    """
    Decorator requiring valid telemetry authentication:
    1. Administrator JWT Bearer token, OR
    2. Valid device-specific sensor token matching the registered device's SHA-256 hash
       (or master server sensor token).
    Enforces device status (REVOKED / PENDING rejected with 403) and ensures a sensor token
    cannot impersonate a different device.
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if request.method == "OPTIONS":
                return f(*args, **kwargs)

            jwt_handled, jwt_err = _authenticate_sensor_jwt()
            if jwt_handled:
                return jwt_err if jwt_err else f(*args, **kwargs)

            sensor_token, device_id, id_err = _extract_sensor_identity()
            if id_err:
                return id_err
            sensor_token = sensor_token or ""

            if device_id:
                found, authorized, dev_err = _verify_registered_device(device_id, sensor_token, _get_target_db_path())
                if found:
                    return f(*args, **kwargs) if authorized else dev_err

            if _matches_universal_sensor_token(sensor_token):
                _set_current_user({"role": "Sensor", "username": device_id or "telemetry_sensor"})
                return f(*args, **kwargs)

            return jsonify({"error": "Unauthorized: Valid Sensor Token or Admin JWT required"}), 401
        return wrapper
    return decorator
