
"""Routes for the web pages and authentication flow."""

import base64
import io
from functools import wraps

import qrcode
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from .. import audit, auth_service as svc, config
from ..utils import now

bp = Blueprint("web", __name__)


# Helpers
def _ip() -> str:
    return request.remote_addr or ""


def _token() -> str | None:
    return request.cookies.get(config.COOKIE_NAME)


def _set_session_cookie(resp, token: str):
    # Keep the session cookie restricted to HTTPS and unavailable to JavaScript.
    resp.set_cookie(
        config.COOKIE_NAME,
        token,
        httponly=True,
        secure=True,
        samesite="Strict",
        path="/",
    )
    return resp


def _clear_session_cookie(resp):
    resp.delete_cookie(
        config.COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="Strict",
    )
    return resp


def _to_login(message: str | None = None):
    if message:
        flash(message, "info")

    return _clear_session_cookie(
        make_response(redirect(url_for("web.login")))
    )


def rate_limited(fn):
    """Limit POST requests from the same IP address."""

    @wraps(fn)
    def wrapper(*a, **kw):
        if request.method == "POST":
            state = current_app.extensions["limiter"].check(_ip())

            if state != "ok":
                if state == "blocked_first":
                    audit.log(
                        "RATE_LIMITED",
                        None,
                        None,
                        f"ip={_ip()} path={request.path}",
                    )

                resp = make_response(
                    render_template(
                        "error.html",
                        status=429,
                        title="Too many requests",
                        message="Too many attempts. Please wait a minute and try again.",
                    ),
                    429,
                )
                resp.headers["Retry-After"] = str(
                    config.RATE_LIMIT_WINDOW_SECONDS
                )
                return resp

        return fn(*a, **kw)

    return wrapper


def guarded(fn):
    """Handle authentication and permission errors from the service layer."""

    @wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except svc.PermissionDenied:
            abort(403)
        except svc.AuthError:
            return _to_login(
                "Your session has expired. Please sign in again."
            )

    return wrapper


def _page_context(token: str) -> dict:
    """Get the shared data needed by signed-in pages."""
    ov = svc.get_overview(token)

    remaining = int(
        min(
            (ov["idle_deadline"] - now()).total_seconds(),
            (ov["absolute_expiry"] - now()).total_seconds(),
        )
    )

    return {"ov": ov, "remaining": max(remaining, 0)}


def _qr_data_uri(uri: str) -> str:
    buf = io.BytesIO()
    qrcode.make(uri, box_size=6, border=2).save(buf, format="PNG")

    return "data:image/png;base64," + base64.b64encode(
        buf.getvalue()
    ).decode()


# Public pages
@bp.route("/")
def index():
    return redirect(url_for("web.dashboard"))


@bp.route("/login", methods=["GET", "POST"])
@rate_limited
def login():
    if request.method == "POST":
        try:
            token = svc.login(
                request.form.get("username", ""),
                request.form.get("password", ""),
                ip=_ip(),
            )
            step = svc.mfa_status(token)
        except svc.AuthError as e:
            return render_template("login.html", error=str(e)), 401

        resp = make_response(
            redirect(
                url_for(
                    "web.mfa_setup"
                    if step == "setup"
                    else "web.mfa_verify"
                )
            )
        )
        return _set_session_cookie(resp, token)

    return render_template("login.html")


@bp.route("/register", methods=["GET", "POST"])
@rate_limited
def register():
    if request.method == "POST":
        try:
            svc.register(
                request.form.get("username", ""),
                request.form.get("email", ""),
                request.form.get("password", ""),
                request.form.get("confirm", ""),
            )
        except svc.AuthError as e:
            return (
                render_template(
                    "register.html",
                    error=str(e),
                    username=request.form.get("username", ""),
                    email=request.form.get("email", ""),
                ),
                400,
            )

        flash(
            "Account created. Sign in to finish setting up two-factor authentication.",
            "success",
        )
        return redirect(url_for("web.login"))

    return render_template("register.html")


# Two-factor authentication
@bp.route("/mfa/setup", methods=["GET", "POST"])
@rate_limited
def mfa_setup():
    token = _token()

    try:
        secret, uri = svc.begin_totp_setup(token or "")
    except svc.PermissionDenied:
        return redirect(url_for("web.dashboard"))
    except svc.AuthError:
        return _to_login(
            "Your session has expired. Please sign in again."
        )

    error = None

    if request.method == "POST":
        try:
            new_token = svc.confirm_totp_setup(
                token,
                request.form.get("code", ""),
                ip=_ip(),
            )
            return _set_session_cookie(
                make_response(redirect(url_for("web.dashboard"))),
                new_token,
            )
        except svc.AuthError as e:
            if str(e) in (svc.SESSION_ERROR, svc.LOCKED_ERROR):
                return _to_login(str(e))

            error = str(e)

    spaced = " ".join(
        secret[i:i + 4] for i in range(0, len(secret), 4)
    )
    status = 400 if error else 200

    return render_template(
        "mfa_setup.html",
        qr=_qr_data_uri(uri),
        secret=spaced,
        error=error,
    ), status


@bp.route("/mfa/verify", methods=["GET", "POST"])
@rate_limited
def mfa_verify():
    token = _token()

    try:
        if svc.mfa_status(token or "") == "setup":
            return redirect(url_for("web.mfa_setup"))
    except svc.AuthError:
        return _to_login(
            "Your session has expired. Please sign in again."
        )

    if request.method == "POST":
        try:
            new_token = svc.verify_mfa(
                token,
                request.form.get("code", ""),
                ip=_ip(),
            )
            return _set_session_cookie(
                make_response(redirect(url_for("web.dashboard"))),
                new_token,
            )
        except svc.PermissionDenied:
            return redirect(url_for("web.dashboard"))
        except svc.AuthError as e:
            if str(e) in (svc.SESSION_ERROR, svc.LOCKED_ERROR):
                return _to_login(str(e))

            return render_template(
                "mfa_verify.html",
                error=str(e),
            ), 400

    return render_template("mfa_verify.html")


@bp.route("/logout", methods=["POST"])
def logout():
    token = _token()

    if token:
        svc.logout(token)

    return _to_login("You have been signed out.")


# Signed-in pages
@bp.route("/dashboard")
@guarded
def dashboard():
    return render_template(
        "dashboard.html",
        active="overview",
        **_page_context(_token() or ""),
    )


@bp.route("/admin/users")
@guarded
def admin_users():
    token = _token() or ""
    users = svc.list_users(token)
    return render_template(
        "admin_users.html",
        active="admin",
        users=users,
        **_page_context(token),
    )


@bp.route("/admin/users/<int:user_id>/unlock", methods=["POST"])
@guarded
def admin_unlock(user_id: int):
    svc.unlock_user(_token() or "", user_id)
    flash("User unlocked.", "success")
    return redirect(url_for("web.admin_users"))


@bp.route("/admin/audit")
@guarded
def admin_audit():
    token = _token() or ""
    rows = svc.read_audit(token)

    integrity = None
    if request.args.get("verify") == "1":
        integrity = svc.verify_audit(token)

    return render_template(
        "admin_audit.html",
        active="audit",
        rows=rows,
        integrity=integrity,
        **_page_context(token),
    )
