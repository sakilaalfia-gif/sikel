from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session,
    send_from_directory
)
import sqlite3
import os
import uuid
import qrcode
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from werkzeug.utils import secure_filename
from functools import wraps


# ==================================
# APP CONFIGURATION
# ==================================

app = Flask(__name__)
app.secret_key = "sikel-development-secret-key"

DATABASE = os.path.join(app.root_path, "database.db")
UPLOAD_FOLDER = os.path.join(app.root_path, "uploads")
QR_FOLDER = os.path.join(app.root_path, "static", "qrcodes")

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(QR_FOLDER, exist_ok=True)


# ==================================
# DATABASE CONNECTION
# ==================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# ==================================
# INITIALIZE DATABASE
# ==================================

def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'citizen'
        )
    """)

    conn.execute ("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            service_type TEXT NOT NULL,
            description TEXT,
            filename TEXT NOT NULL,
            queue_number TEXT,
            qr_filename TEXT,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
        
    conn.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        application_id INTEGER,
        message TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(application_id) REFERENCES applications(id)
    )
""")
        # Activity Logs Table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_id INTEGER NOT NULL,
            application_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(admin_id) REFERENCES users(id),
            FOREIGN KEY(application_id) REFERENCES applications(id)
        )
    """)

    conn.execute("""
    CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        admin_id INTEGER NOT NULL,
        application_id INTEGER,
        action TEXT NOT NULL,
        details TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(admin_id) REFERENCES users(id),
        FOREIGN KEY(application_id) REFERENCES applications(id)
    )
""")


    # Add columns when upgrading an existing database.
    columns = conn.execute(
        "PRAGMA table_info(applications)"
    ).fetchall()
    column_names = [column["name"] for column in columns]

    if "queue_number" not in column_names:
        conn.execute(
            "ALTER TABLE applications ADD COLUMN queue_number TEXT"
        )

    if "qr_filename" not in column_names:
        conn.execute(
            "ALTER TABLE applications ADD COLUMN qr_filename TEXT"
        )
    if "admin_note" not in column_names:
        conn.execute(
        "ALTER TABLE applications ADD COLUMN admin_note TEXT"
    )

    # Fill queue numbers for older applications.
    old_apps = conn.execute("""
        SELECT id FROM applications
        WHERE queue_number IS NULL OR queue_number = ''
    """).fetchall()

    for item in old_apps:
        conn.execute("""
            UPDATE applications
            SET queue_number = ?
            WHERE id = ?
        """, (f"A-{item['id']:03d}", item["id"]))

    # Demo admin account
    admin = conn.execute(
        "SELECT id FROM users WHERE email = ?",
        ("admin@sikel.local",)
    ).fetchone()

    if not admin:
        conn.execute("""
            INSERT INTO users (name, email, password, role)
            VALUES (?, ?, ?, ?)
        """, (
            "SIKEL Administrator",
            "admin@sikel.local",
            generate_password_hash("Admin123!"),
            "admin"
        ))

    conn.commit()
    conn.close()


# ==================================
# LOGIN PROTECTION
# ==================================

def login_required(route_function):
    @wraps(route_function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.")
            return redirect(url_for("login"))
        return route_function(*args, **kwargs)
    return wrapper


def role_required(required_role):
    def decorator(route_function):
        @wraps(route_function)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") != required_role:
                flash("You are not authorized to access this page.")
                return redirect(url_for("dashboard"))
            return route_function(*args, **kwargs)
        return wrapper
    return decorator


# ==================================
# FILE VALIDATION
# ==================================

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# ==================================
# HOME
# ==================================

@app.route("/")
def home():
    return render_template("index.html")


# ==================================
# REGISTER
# ==================================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return redirect(url_for("register"))

        conn = get_db()
        try:
            hashed_password = generate_password_hash(password)
            conn.execute("""
                INSERT INTO users (name, email, password, role)
                VALUES (?, ?, ?, 'citizen')
            """, (name, email, hashed_password))
            conn.commit()
            flash("Registration successful!")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email is already registered.")
        finally:
            conn.close()

    return render_template("register.html")


# ==================================
# LOGIN
# ==================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


# ==================================
# DASHBOARD
# ==================================



@app.route("/dashboard")
@login_required
def dashboard():

    if session.get("role") == "admin":

        conn = get_db()

        total_applications = conn.execute(
            "SELECT COUNT(*) FROM applications"
        ).fetchone()[0]

        pending_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Pending",)
        ).fetchone()[0]

        under_review_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Under Review",)
        ).fetchone()[0]

        approved_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Approved",)
        ).fetchone()[0]

        completed_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Completed",)
        ).fetchone()[0]

        need_revision_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Need Revision",)
        ).fetchone()[0]

        rejected_count = conn.execute(
            "SELECT COUNT(*) FROM applications WHERE status = ?",
            ("Rejected",)
        ).fetchone()[0]

        # Get the latest 5 admin activities
        recent_logs = conn.execute("""
            SELECT
                activity_logs.*,
                users.name AS admin_name,
                applications.queue_number
            FROM activity_logs
            JOIN users
                ON activity_logs.admin_id = users.id
            LEFT JOIN applications
                ON activity_logs.application_id = applications.id
            ORDER BY activity_logs.created_at DESC
            LIMIT 5
        """).fetchall()

        conn.close()

        return render_template(
            "admin_dashboard.html",
            name=session["name"],
            total_applications=total_applications,
            pending_count=pending_count,
            under_review_count=under_review_count,
            approved_count=approved_count,
            completed_count=completed_count,
            need_revision_count=need_revision_count,
            rejected_count=rejected_count,
            recent_logs=recent_logs
        )

    # Citizen Dashboard
    conn = get_db()

    unread_notifications = conn.execute("""
        SELECT COUNT(*)
        FROM notifications
        WHERE user_id = ? AND is_read = 0
    """, (session["user_id"],)).fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        name=session["name"],
        role=session["role"],
        unread_notifications=unread_notifications
    )



# ==================================
# SUBMIT APPLICATION + QUEUE + QR
# ==================================

@app.route("/apply", methods=["GET", "POST"])
@login_required
@role_required("citizen")
def apply():
    if request.method == "POST":
        service_type = request.form.get("service_type")
        description = request.form.get("description", "").strip()
        document = request.files.get("document")

        allowed_services = [
            "KTP",
            "Family Card (KK)",
            "Moving Letter"
        ]

        if service_type not in allowed_services:
            flash("Please select a valid service.")
            return redirect(url_for("apply"))

        if not document or document.filename == "":
            flash("Please upload your required document.")
            return redirect(url_for("apply"))

        if not allowed_file(document.filename):
            flash("Only PDF, PNG, JPG, and JPEG are allowed.")
            return redirect(url_for("apply"))

        original_filename = secure_filename(document.filename)
        extension = original_filename.rsplit(".", 1)[1].lower()
        unique_filename = f"{uuid.uuid4().hex}.{extension}"

        document_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            unique_filename
        )
        document.save(document_path)

        conn = get_db()
        qr_path = None

        try:
            cursor = conn.execute("""
                INSERT INTO applications (
                    user_id, service_type, description, filename
                )
                VALUES (?, ?, ?, ?)
            """, (
                session["user_id"],
                service_type,
                description,
                unique_filename
            ))

            application_id = cursor.lastrowid
            queue_number = f"A-{application_id:03d}"

            qr_filename = f"queue_{application_id}.png"
            qr_path = os.path.join(QR_FOLDER, qr_filename)

            # QR stores ticket details for offline demonstration.
            qr_content = (
                "SIKEL - Sistem Informasi Kelurahan\n"
                f"Application ID: {application_id}\n"
                f"Queue Number: {queue_number}\n"
                f"Service: {service_type}\n"
                f"Citizen: {session['name']}\n"
                "Status: Pending"
            )

            qr_image = qrcode.make(qr_content)
            qr_image.save(qr_path)

            conn.execute("""
                UPDATE applications
                SET queue_number = ?, qr_filename = ?
                WHERE id = ?
            """, (queue_number, qr_filename, application_id))

            conn.commit()
            flash(
                f"Application submitted! Your queue number is {queue_number}."
            )

        except Exception:
            conn.rollback()
            if os.path.exists(document_path):
                os.remove(document_path)
            if qr_path and os.path.exists(qr_path):
                os.remove(qr_path)
            raise
        finally:
            conn.close()

        return redirect(url_for("my_applications"))

    return render_template("application.html")


# ==================================
# CITIZEN APPLICATION TRACKING
# ==================================

@app.route("/my-applications")
@login_required
@role_required("citizen")
def my_applications():
    conn = get_db()
    applications = conn.execute("""
        SELECT * FROM applications
        WHERE user_id = ?
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()
    conn.close()

    return render_template(
        "my_applications.html",
        applications=applications
    )
    
@app.route("/notifications")
@login_required
@role_required("citizen")
def notifications():
    conn = get_db()

    # Get notifications for the logged-in citizen
    user_notifications = conn.execute("""
        SELECT *
        FROM notifications
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (session["user_id"],)).fetchall()

    # Mark notifications as read
    conn.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = ?
    """, (session["user_id"],))

    conn.commit()
    conn.close()

    return render_template(
        "notifications.html",
        notifications=user_notifications
    )



# ==================================
# ADMIN APPLICATION MANAGEMENT
# ==================================

@app.route("/admin/applications")
@login_required
@role_required("admin")
def admin_applications():
    conn = get_db()
    applications = conn.execute("""
        SELECT applications.*, users.name, users.email
        FROM applications
        JOIN users ON applications.user_id = users.id
        ORDER BY applications.id DESC
    """).fetchall()
    conn.close()

    return render_template(
        "admin_applications.html",
        applications=applications
    )

# ==================================
# ADMIN APPLICATION DETAIL
# ==================================

@app.route("/admin/application/<int:application_id>")
@login_required
@role_required("admin")
def admin_application_detail(application_id):

    conn = get_db()

    application = conn.execute("""
        SELECT applications.*, users.name, users.email
        FROM applications
        JOIN users ON applications.user_id = users.id
        WHERE applications.id = ?
    """, (application_id,)).fetchone()

    conn.close()

    if not application:
        flash("Application not found.")
        return redirect(url_for("admin_applications"))

    return render_template(
        "admin_application_detail.html",
        application=application
    )

# ==================================
# ADMIN UPDATE STATUS
# ==================================



@app.route("/admin/application/<int:application_id>/status", methods=["POST"])
@login_required
@role_required("admin")
def update_status(application_id):

    status = request.form.get("status")
    admin_note = request.form.get("admin_note", "").strip()

    allowed_statuses = [
        "Pending",
        "Under Review",
        "Need Revision",
        "Approved",
        "Completed",
        "Rejected"
    ]

    if status not in allowed_statuses:
        flash("Invalid application status.")
        return redirect(url_for("admin_applications"))

    conn = get_db()

    application = conn.execute("""
        SELECT user_id, queue_number, status, admin_note
        FROM applications
        WHERE id = ?
    """, (application_id,)).fetchone()

    if application is None:
        conn.close()
        flash("Application not found.")
        return redirect(url_for("admin_applications"))

    user_id = application["user_id"]
    queue_number = application["queue_number"]
    old_status = application["status"]
    old_note = application["admin_note"] or ""

    status_changed = old_status != status
    note_changed = old_note != admin_note

    if status_changed or note_changed:

        # Update application
        conn.execute("""
            UPDATE applications
            SET status = ?, admin_note = ?
            WHERE id = ?
        """, (status, admin_note, application_id))

        # Create notification
        message = f"Your application {queue_number} has been updated."

        if status_changed:
            message += f" New status: {status}."

        if note_changed and admin_note:
            message += f" Admin note: {admin_note}"
        elif note_changed:
            message += " The admin updated your note."

        conn.execute("""
            INSERT INTO notifications
            (user_id, application_id, message)
            VALUES (?, ?, ?)
        """, (user_id, application_id, message))

        # Save admin activity log
        log_details = (
            f"Application {queue_number} updated. "
            f"Status: {old_status} -> {status}. "
            f"Admin note: {admin_note or 'No note'}"
        )

        conn.execute("""
            INSERT INTO activity_logs
            (admin_id, application_id, action, details)
            VALUES (?, ?, ?, ?)
        """, (
            session["user_id"],
            application_id,
            "Update Application",
            log_details
        ))

        conn.commit()
        flash("Application updated, notification sent, and activity logged!")

    else:
        flash("No changes were made.")

    conn.close()

    return redirect(url_for("admin_applications"))

# ==================================
# ADMIN ACTIVITY LOGS
# ==================================

@app.route("/admin/activity-logs")
@login_required
@role_required("admin")
def admin_activity_logs():

    conn = get_db()

    logs = conn.execute("""
        SELECT
            activity_logs.*,
            users.name AS admin_name,
            applications.queue_number
        FROM activity_logs
        JOIN users
            ON activity_logs.admin_id = users.id
        LEFT JOIN applications
            ON activity_logs.application_id = applications.id
        ORDER BY activity_logs.created_at DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin_activity_logs.html",
        logs=logs
    )

# ==================================
# ADMIN VIEW DOCUMENT
# ==================================

@app.route("/admin/document/<filename>")
@login_required
@role_required("admin")
def view_document(filename):

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename,
        as_attachment=False
    )

# ==================================
# LOGOUT
# ==================================

@app.route("/logout")
def logout():
    session.clear()
    flash("You have logged out.")
    return redirect(url_for("home"))


# ==================================
# RUN SERVER
# ==================================

if __name__ == "__main__":
    init_db()

    print("\n=== SIKEL ROUTES ===")
    for rule in app.url_map.iter_rules():
        print(rule.endpoint, "->", rule.rule)

    app.run(host="0.0.0.0", port=5000, debug=True)
