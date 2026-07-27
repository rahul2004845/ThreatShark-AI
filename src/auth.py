from functools import wraps

from flask import jsonify, request, session

from config import API_TOKEN, AUTH_ENABLED


ROLE_ORDER = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3
}


def current_user():
    return session.get("user")


def has_role(required_role):
    user = current_user()

    if not user:
        return False

    return ROLE_ORDER.get(user.get("role", ""), 0) >= ROLE_ORDER.get(
        required_role,
        99
    )


def require_token(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not AUTH_ENABLED:
            return fn(*args, **kwargs)

        token = request.headers.get("X-API-Token", "")

        if token != API_TOKEN and not has_role("analyst"):
            return jsonify(
                {
                    "status": "error",
                    "message": "Unauthorized"
                }
            ), 401

        return fn(*args, **kwargs)

    return wrapper


def require_role(role):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not AUTH_ENABLED:
                return fn(*args, **kwargs)

            token = request.headers.get("X-API-Token", "")

            if token == API_TOKEN or has_role(role):
                return fn(*args, **kwargs)

            return jsonify(
                {
                    "status": "error",
                    "message": "Forbidden"
                }
            ), 403

        return wrapper

    return decorator
