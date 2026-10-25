"""Flask application factory: security configuration lives here (headers, cookies, CSRF, errors)."""
import logging

from flask import Flask, render_template
from flask_wtf.csrf import CSRFError, CSRFProtect

from .. import config
from ..database import init_db
from .ratelimit import RateLimiter

log = logging.getLogger("securefin.web")

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")


def create_app() -> Flask:
    init_db()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=config.FLASK_SECRET_KEY,
        # Flask's own signed cookie (flash messages + CSRF secret) gets the same hardened flags.
        SESSION_COOKIE_NAME="sf_flask",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=16 * 1024,   # reject oversized request bodies
        WTF_CSRF_TIME_LIMIT=None,       # CSRF token lasts as long as the Flask session cookie
    )
    CSRFProtect(app)
    app.extensions["limiter"] = RateLimiter(config.RATE_LIMIT_ATTEMPTS, config.RATE_LIMIT_WINDOW_SECONDS)

    from .routes import bp
    app.register_blueprint(bp)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def _page(status: int, title: str, message: str):
        return render_template("error.html", status=status, title=title, message=message), status

    @app.errorhandler(CSRFError)
    def csrf_error(_e):
        return _page(400, "Form expired",
                     "Your form could not be verified. Go back, reload the page and try again.")

    @app.errorhandler(403)
    def forbidden(_e):
        return _page(403, "Access denied", "You do not have permission to view this page.")

    @app.errorhandler(404)
    def not_found(_e):
        return _page(404, "Page not found", "The page you are looking for does not exist.")

    @app.errorhandler(413)
    def too_large(_e):
        return _page(413, "Request too large", "That request was too large.")

    @app.errorhandler(429)
    def too_many(_e):
        return _page(429, "Too many requests", "Too many attempts. Please wait a minute and try again.")

    @app.errorhandler(Exception)
    def unexpected(e):
        # Secure error handling: log details server-side, show nothing internal to the user.
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return _page(e.code or 500, e.name, "The request could not be completed.")
        log.exception("unhandled error")
        return _page(500, "Something went wrong", "An unexpected error occurred. Please try again.")

    return app
