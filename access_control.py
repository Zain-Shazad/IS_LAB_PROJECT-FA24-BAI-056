
from functools import wraps
from flask import session, redirect, url_for, abort


ROLE_PERMISSIONS = {
    "customer": ["view_own", "apply_loan"],
    "officer": ["view_loans", "approve_loan", "reject_loan"],
    "auditor": ["view_loans", "view_audit"],
    "admin": ["manage_users", "view_system"]
}


def has_permission(role, permission):
    return permission in ROLE_PERMISSIONS.get(role, [])


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))

            if session.get("role") not in allowed_roles:
                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator
