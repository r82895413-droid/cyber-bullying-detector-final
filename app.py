import os, re, secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, session, render_template
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import text

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "CHANGE-ME-BEFORE-DEPLOY")
db_url = os.environ.get("DATABASE_URL", "")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
if db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url or "sqlite:///local-dev.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    display_name = db.Column(db.String(60), nullable=False)
    role = db.Column(db.String(12), nullable=False)
    link_code = db.Column(db.String(12), unique=True, nullable=True)
    guardian_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)

class Analysis(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    category = db.Column(db.String(16), nullable=False)
    excerpt = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

class Notice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    guardian_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    message = db.Column(db.String(240), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    seen = db.Column(db.Boolean, default=False, nullable=False)

def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return jsonify({"error": "يلزم تسجيل الدخول"}), 401
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/me")
def me():
    u = current_user()
    if not u:
        return jsonify({"user": None})
    return jsonify({"user": {
        "id": u.id, "name": u.display_name, "email": u.email, "role": u.role,
        "link_code": u.link_code if u.role == "student" else None,
        "linked": bool(u.guardian_id) if u.role == "student" else bool(
            User.query.filter_by(guardian_id=u.id).first())
    }})

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or "").strip()
    role = data.get("role")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"error": "أدخلي بريدًا إلكترونيًا صحيحًا"}), 400
    if len(password) < 10:
        return jsonify({"error": "كلمة المرور يجب أن تكون 10 أحرف على الأقل"}), 400
    if not name or len(name) > 60 or role not in ("student", "parent"):
        return jsonify({"error": "تحققي من الاسم ونوع الحساب"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "هذا البريد مسجل مسبقًا"}), 409
    code = secrets.token_urlsafe(7)[:10].upper() if role == "student" else None
    u = User(email=email, password_hash=generate_password_hash(password),
             display_name=name, role=role, link_code=code)
    db.session.add(u)
    db.session.commit()
    session.clear()
    session["uid"] = u.id
    session.permanent = True
    return jsonify({"ok": True, "user": {
        "name": u.display_name, "role": u.role, "link_code": u.link_code
    }}), 201

@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    u = User.query.filter_by(email=email).first()
    if not u or not check_password_hash(u.password_hash, password):
        return jsonify({"error": "البريد أو كلمة المرور غير صحيحة"}), 401
    session.clear()
    session["uid"] = u.id
    session.permanent = True
    return jsonify({"ok": True, "user": {
        "name": u.display_name, "role": u.role,
        "link_code": u.link_code if u.role == "student" else None
    }})

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})

@app.post("/api/link")
@login_required
def link_guardian():
    u = current_user()
    if u.role != "parent":
        return jsonify({"error": "هذه الميزة مخصصة لولي الأمر"}), 403
    code = ((request.get_json(silent=True) or {}).get("code") or "").strip().upper()
    student = User.query.filter_by(link_code=code, role="student").first()
    if not student:
        return jsonify({"error": "رمز الربط غير صحيح"}), 404
    if student.guardian_id and student.guardian_id != u.id:
        return jsonify({"error": "هذا الحساب مرتبط بولي أمر آخر. تواصلوا مع الدعم"}), 409
    student.guardian_id = u.id
    db.session.add(Notice(guardian_id=u.id, student_id=student.id,
                          message="تم ربط حساب الطالب بنجاح."))
    db.session.commit()
    return jsonify({"ok": True, "message": "تم ربط الحساب بنجاح"})

def classify(message):
    # Basic keyword screening only; not an AI model and may miss context.
    bad = ["غبي", "فاشل", "حقير", "سخيف", "يا حمار", "متخلف", "أكرهك", "بكرهك"]
    review = ["تهديد", "سأؤذي", "ابتزاز", "انشر صورتك", "عنوانك", "رقمك"]
    if any(w in message for w in bad):
        return "high"
    if any(w in message for w in review):
        return "review"
    return "low"

@app.post("/api/analyze")
@login_required
def analyze():
    u = current_user()
    if u.role != "student":
        return jsonify({"error": "التحليل متاح لحساب الطالب"}), 403
    data = request.get_json(silent=True) or {}
    message = (data.get("text") or "").strip()
    if not message or len(message) > 2000:
        return jsonify({"error": "أدخلي نصًا من 1 إلى 2000 حرف"}), 400
    category = classify(message)
    # Store only a short excerpt. Avoid entering names or private information.
    row = Analysis(student_id=u.id, category=category, excerpt=message[:120])
    db.session.add(row)
    if category in ("high", "review") and u.guardian_id:
        label = "محتوى قد يحتاج إلى مراجعة" if category == "review" else "مؤشر محتوى مسيء محتمل"
        db.session.add(Notice(guardian_id=u.guardian_id, student_id=u.id, message=label))
    db.session.commit()
    labels = {"low": "آمن مبدئيًا", "review": "يحتاج مراجعة", "high": "مسيء محتمل"}
    return jsonify({"category": category, "label": labels[category],
                    "message": "هذا فحص أولي وقد يخطئ؛ راجعوا السياق بشريًا."})

@app.get("/api/dashboard")
@login_required
def dashboard():
    u = current_user()
    if u.role == "student":
        rows = Analysis.query.filter_by(student_id=u.id).order_by(
            Analysis.created_at.desc()).limit(30).all()
        counts = {k: Analysis.query.filter_by(student_id=u.id, category=k).count()
                  for k in ("low", "review", "high")}
        return jsonify({
            "counts": counts,
            "linked": bool(u.guardian_id),
            "history": [{"category": r.category, "excerpt": r.excerpt,
                         "created_at": r.created_at.isoformat() + "Z"} for r in rows]
        })
    students = User.query.filter_by(guardian_id=u.id, role="student").all()
    student_ids = [s.id for s in students]
    notices = Notice.query.filter_by(guardian_id=u.id).order_by(
        Notice.created_at.desc()).limit(50).all()
    counts = {k: Analysis.query.filter(
        Analysis.student_id.in_(student_ids), Analysis.category == k).count()
        if student_ids else 0 for k in ("low", "review", "high")}
    return jsonify({
        "linked_students": [{"name": s.display_name, "email": s.email} for s in students],
        "counts": counts,
        "notices": [{"message": n.message, "seen": n.seen,
                     "created_at": n.created_at.isoformat() + "Z"} for n in notices]
    })

@app.get("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify({"status": "ok", "database": "connected"})
    except Exception:
        return jsonify({"status": "error", "database": "unavailable"}), 503

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
