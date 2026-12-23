"""Personal Expense Tracker: Flask + MongoDB + Chart.js."""
import os
import re
import secrets
from datetime import date, timedelta
from functools import wraps

from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

CATEGORIES = {
    "expense": ["Food", "Travel", "Rent", "Bills", "Shopping", "Health", "Education", "Other"],
    "income": ["Salary", "Business", "Gift", "Other"],
}


def last_months(month, count=6):
    """['2026-07', ..., '2026-12'] ending at `month`."""
    year, m = map(int, month.split("-"))
    total = year * 12 + m - 1
    return [f"{t // 12}-{t % 12 + 1:02d}" for t in range(total - count + 1, total + 1)]


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def create_app(entries=None, users=None):
    app = Flask(__name__)
    app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    if entries is None:
        client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
        db = client["expense_tracker"]
        entries, users = db["transactions"], db["users"]
        users.create_index("username", unique=True)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE") == "1",
                      PERMANENT_SESSION_LIFETIME=timedelta(days=30))

    def csrf_token():
        session.setdefault("csrf", secrets.token_hex(16))
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["money"] = lambda paise: f"₹{paise / 100:,.2f}"

    @app.before_request
    def check_csrf():
        if request.method == "POST" and request.form.get("csrf") != session.get("csrf", ""):
            abort(400, "Form expired. Refresh the page and try again.")

    def start_session(user_id, username, remember=False):
        session.clear()
        session["user_id"], session["username"] = str(user_id), username
        session.permanent = remember

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
                flash("Username must be 3-20 letters, numbers or underscores.")
            elif len(password) < 8 or password != request.form.get("confirm"):
                flash("Passwords must match and have at least 8 characters.")
            else:
                try:
                    users.insert_one({"username": username,
                                      "password_hash": generate_password_hash(password)})
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except DuplicateKeyError:
                    flash("That username is already taken.")
        return render_template("auth.html", register=True)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            user = users.find_one({"username": username})
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                start_session(user["_id"], username, bool(request.form.get("remember")))
                return redirect(url_for("index"))
            flash("Invalid username or password.")
        return render_template("auth.html", register=False)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index():
        month = request.args.get("month", "")
        try:
            date.fromisoformat(month + "-01")
        except ValueError:
            month = date.today().strftime("%Y-%m")

        months = last_months(month)
        trend = {kind: dict.fromkeys(months, 0) for kind in CATEGORIES}
        by_category, rows = {}, []
        # Dates are stored as YYYY-MM-DD text, so they sort and compare correctly
        for item in entries.find({"user_id": session["user_id"], "date": {"$gte": months[0], "$lte": month + "-31"}}):
            key = item["date"][:7]
            trend[item["type"]][key] += item["amount"]
            if key == month:
                rows.append(item)
                if item["type"] == "expense":
                    name = item["category"]
                    by_category[name] = by_category.get(name, 0) + item["amount"]
        rows.sort(key=lambda r: r["date"], reverse=True)

        income, expense = trend["income"][month], trend["expense"][month]
        charts = {
            "months": months,
            "income": [v / 100 for v in trend["income"].values()],
            "expense": [v / 100 for v in trend["expense"].values()],
            "categories": list(by_category),
            "amounts": [v / 100 for v in by_category.values()],
        }
        return render_template("index.html", month=month, rows=rows, income=income,
                               expense=expense, charts=charts, categories=CATEGORIES,
                               today=date.today().isoformat())

    @app.post("/add")
    @login_required
    def add():
        form = request.form
        try:
            kind = form["type"]
            amount = float(form["amount"])
            day = date.fromisoformat(form["date"]).isoformat()
            category = form["category"]
            if category not in CATEGORIES[kind] or not 0.01 <= amount <= 1e9:
                raise ValueError
        except (KeyError, ValueError):
            flash("Please enter a valid amount, date and category.")
            return redirect(url_for("index"))
        # Money is stored as whole paise to avoid rounding errors
        entries.insert_one({"user_id": session["user_id"], "type": kind, "amount": round(amount * 100), "date": day,
                            "category": category, "note": form.get("note", "").strip()[:100]})
        return redirect(url_for("index", month=day[:7]))

    @app.post("/delete/<item_id>")
    @login_required
    def delete(item_id):
        try:
            entries.delete_one({"_id": ObjectId(item_id), "user_id": session["user_id"]})
        except InvalidId:
            abort(404)
        return redirect(url_for("index", month=request.form.get("month")))

    return app


if __name__ == "__main__":
    create_app().run(debug=os.getenv("FLASK_DEBUG") == "1")