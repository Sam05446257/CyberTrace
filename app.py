import os
import time
import hmac
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from flask import Flask, abort, flash, make_response, redirect, render_template, request, session, url_for

from config import DATABASE_PATH, SECRET_KEY
from database import (
    create_investigation,
    dashboard_stats,
    delete_investigation,
    get_investigation,
    initialize_database,
    list_investigations,
)
from modules.dns_lookup import lookup_dns
from modules.domain_lookup import InvestigationError, lookup_domain, normalize_domain
from modules.report_generator import generate_report
from modules.risk_analysis import assess_domain
from modules.subdomain_discovery import verify_subdomains
from modules.username_lookup import review_username


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=SECRET_KEY,
        DATABASE=str(DATABASE_PATH),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("CYBERTRACE_COOKIE_SECURE", "0") == "1",
    )
    if test_config:
        app.config.update(test_config)
    initialize_database(app.config["DATABASE"])
    request_times: dict[str, deque[float]] = defaultdict(deque)

    @app.before_request
    def protect_posts() -> Any:
        if request.method == "POST":
            token = session.get("_csrf_token")
            submitted = request.form.get("_csrf_token", "")
            if not token or not submitted or not hmac.compare_digest(token, submitted):
                abort(400, description="Form expired or invalid. Reload the page and try again.")
            now = time.monotonic()
            bucket = request_times[request.remote_addr or "local"]
            while bucket and now - bucket[0] > 60:
                bucket.popleft()
            if len(bucket) >= 20:
                return render_template(
                    "error.html", code=429,
                    message="Request limit reached. Wait a minute before trying again.",
                ), 429
            bucket.append(now)
        return None

    @app.context_processor
    def inject_template_values() -> dict[str, Any]:
        if "_csrf_token" not in session:
            session["_csrf_token"] = os.urandom(24).hex()
        return {"csrf_token": session["_csrf_token"]}

    @app.after_request
    def set_security_headers(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        )
        return response

    @app.route("/")
    def index() -> str:
        return render_template("index.html", stats=dashboard_stats(app.config["DATABASE"]))

    @app.route("/domain", methods=["GET", "POST"])
    def domain_page() -> str:
        result = None
        record_id = None
        if request.method == "POST":
            try:
                domain = normalize_domain(request.form.get("domain", ""))
                result = lookup_domain(domain)
                result["dns"] = lookup_dns(domain)
                record_id = create_investigation(
                    app.config["DATABASE"], "domain", domain, "completed",
                    "Domain registration and public DNS information collected.", result,
                )
                flash(f"Domain investigation CT-{record_id:06d} saved.", "success")
            except InvestigationError as exc:
                flash(str(exc), "error")
        return render_template("domain.html", result=result, record_id=record_id)

    @app.route("/dns", methods=["GET", "POST"])
    def dns_page() -> str:
        result = None
        record_id = None
        if request.method == "POST":
            try:
                result = lookup_dns(request.form.get("domain", ""))
                record_id = create_investigation(
                    app.config["DATABASE"], "dns", result["domain"], "completed",
                    "Public DNS record lookup completed.", result,
                )
            except InvestigationError as exc:
                flash(str(exc), "error")
        return render_template("dns.html", result=result, record_id=record_id)

    @app.route("/subdomains", methods=["GET", "POST"])
    def subdomains_page() -> str:
        result = None
        record_id = None
        if request.method == "POST":
            try:
                result = verify_subdomains(
                    request.form.get("domain", ""), request.form.get("subdomains", "")
                )
                record_id = create_investigation(
                    app.config["DATABASE"], "subdomains", result["domain"], "completed",
                    f"Verified {len(result['results'])} user-supplied subdomain names.", result,
                )
            except InvestigationError as exc:
                flash(str(exc), "error")
        return render_template("subdomains.html", result=result, record_id=record_id)

    @app.route("/username", methods=["GET", "POST"])
    def username_page() -> str:
        record_id = None
        username = ""
        if request.method == "POST":
            try:
                result = review_username(request.form.get("username", ""))
                username = result["username"]
                record_id = create_investigation(
                    app.config["DATABASE"], "username", username, "manual_review",
                    result["summary"], result,
                )
                flash("Manual-review case saved. No external platforms were contacted.", "success")
            except InvestigationError as exc:
                flash(str(exc), "error")
        return render_template("username.html", record_id=record_id, username=username)

    @app.route("/risk", methods=["GET", "POST"])
    def risk_page() -> str:
        result = None
        record_id = None
        if request.method == "POST":
            try:
                result = assess_domain(request.form.get("domain", ""))
                record_id = create_investigation(
                    app.config["DATABASE"], "risk", result["domain"], "completed",
                    f"{result['level']} risk rating, score {result['score']}/100.", result,
                    risk_score=result["score"],
                )
            except InvestigationError as exc:
                flash(str(exc), "error")
        return render_template("risk.html", result=result, record_id=record_id)

    @app.route("/history")
    def history_page() -> str:
        records = list_investigations(app.config["DATABASE"])
        return render_template("history.html", records=records)

    @app.route("/history/<int:record_id>/delete", methods=["POST"])
    def delete_record(record_id: int) -> Any:
        if not delete_investigation(app.config["DATABASE"], record_id):
            flash("Investigation not found.", "error")
        else:
            flash("Investigation deleted.", "success")
        return redirect(url_for("history_page"))

    @app.route("/reports")
    def reports_page() -> str:
        return render_template("reports.html", records=list_investigations(app.config["DATABASE"]))

    @app.route("/reports/<int:record_id>.pdf")
    def download_report(record_id: int) -> Any:
        record = get_investigation(app.config["DATABASE"], record_id)
        if record is None:
            abort(404)
        pdf = generate_report(record)
        response = make_response(pdf)
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = f'attachment; filename="CyberTrace-CT-{record_id:06d}.pdf"'
        return response

    @app.route("/settings")
    def settings_page() -> str:
        return render_template(
            "settings.html",
            database_path=Path(app.config["DATABASE"]).name,
            rdap_configured=True,
            secret_key_configured=bool(os.environ.get("CYBERTRACE_SECRET_KEY")),
        )

    @app.errorhandler(400)
    def bad_request(error: Any) -> tuple[str, int]:
        return render_template("error.html", code=400, message=getattr(error, "description", "Invalid request.")), 400

    @app.errorhandler(404)
    def not_found(error: Any) -> tuple[str, int]:
        return render_template("error.html", code=404, message="The requested page or report was not found."), 404

    @app.errorhandler(429)
    def rate_limited(error: Any) -> tuple[str, int]:
        return render_template("error.html", code=429, message="Too many requests. Please wait before trying again."), 429

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
