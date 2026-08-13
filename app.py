import os
import re
import hmac
import json
import base64
import psycopg2
from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash
import bcrypt
import time
from datetime import datetime
from zoneinfo import ZoneInfo

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret")
secret_key = os.environ.get("JWT_SECRET", "dev-jwt-secret")
admin_key = os.environ.get("ADMIN_REGISTRATION_CODE")


def get_db():
    database_url = os.environ.get("DATABASE_URL")
    if database_url:
        return psycopg2.connect(database_url)
    return psycopg2.connect(
        host=os.environ["DB_HOST"],
        port=os.environ["DB_PORT"],
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"]
    )


def validate_password(password, first_name, last_name, username):
    """Validate the password according to the following rules:"""
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if username.lower() in password.lower() or first_name.lower() in password.lower() or last_name.lower() in password.lower():
        return False
    return True


def generate_jwt(username, secret):
    """Generate a simple JWT with a username and expiration time."""
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"username": username, "exp": int(time.time()) + 3600}

    header_json = json.dumps(header)
    payload_json = json.dumps(payload)

    header_b64 = base64.urlsafe_b64encode(header_json.encode()).decode()
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).decode()

    message = f"{header_b64}.{payload_b64}"
    signature = hmac.new(secret.encode(), message.encode(), "sha256").hexdigest()
    return f"{message}.{signature}"


def verify_jwt(token):
    """Verify a JWT and return the username if valid, otherwise return None."""
    if not token:
        return None
    try:
        header_b64, payload_b64, signature = token.split('.')
        message = f"{header_b64}.{payload_b64}"
        expected_signature = hmac.new(secret_key.encode(), message.encode(), "sha256").hexdigest()
        if signature != expected_signature:
            return None
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode()).decode())
        if payload.get("exp", 0) < time.time():
            return None
        return payload.get("username")
    except Exception:
        return None

def convert_to_eastern(utc_str):
    """Convert a UTC datetime string to Eastern Time and format it."""
    if utc_str is None:
        return None
    eastern = utc_str.astimezone(ZoneInfo("America/New_York"))
    return eastern.strftime('%Y-%m-%d %I:%M %p')

def get_role(username):
    """Look up a user's role. Returns None if the user can't be found."""
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE username = %s", (username,))
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        conn.close()

@app.context_processor
def inject_user():
    """Makes the current user's name/role available to every template for the navbar."""
    jwt = session.get('jwt')
    username = verify_jwt(jwt)
    return dict(
        current_user=username or 'Unknown',
        current_role=session.get('role') if username else None
    )

@app.route('/', methods=['GET'])
def index():
    return render_template("home.html")

def user_creation_check(form):
    """Check the form data for creating a new user and return a status code and message."""
    required = ['first_name', 'last_name', 'username', 'email_address', 'password']
    for field in required:
        if not form.get(field, '').strip():
            return False, 4, f"Missing {field.replace('_', ' ')}"

    first_name = form['first_name']
    last_name = form['last_name']
    username = form['username']
    email_address = form['email_address']
    password = form['password']
    admin_code = form.get('admin_code', '').strip()

    role = "employee"
    if admin_code:
        if admin_code == admin_key:
            role = 'admin'
        else:
            print("CREATE_USER STATUS_ADMIN_ERROR:", 4)
            return False, 4, "Incorrect admin registration code."

    if not validate_password(password, first_name, last_name, username):
        print("CREATE_USER STATUS_PASSWORD:", 4)
        return False, 4, ("Password must be at least 8 characters and include an uppercase letter, "
                          "a lowercase letter, and a number, and cannot contain your name or username.")

    password_bytes = password.encode("utf-8")
    pass_hash = bcrypt.hashpw(password_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            print("CREATE_USER STATUS_USERNAME:", 2)
            return False, 2, "That username is already taken."

        cursor.execute("SELECT email_address FROM users WHERE email_address = %s", (email_address,))
        if cursor.fetchone():
            print("CREATE_USER STATUS_EMAIL:", 3)
            return False, 3, "That email is already registered."

        cursor.execute(
            "INSERT INTO users (first_name, last_name, username, email_address, password_hash, role) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (first_name, last_name, username, email_address, pass_hash, role)
        )
        conn.commit()
        return True, 1, "Account created successfully."

    except Exception as e:
        conn.rollback()
        print("CREATE_USER ERROR:", e)
        return False, 4, "Something went wrong creating your account. Please try again."
    finally:
        conn.close()

@app.route('/create_user', methods=['POST'])
def create_user():
    """JSON API used for programmatic registration."""
    ok, status, message = user_creation_check(request.form)
    return jsonify({"status": status, "success": ok, "message": message}), 200

@app.route('/login', methods=['POST'])
def login():
    """JSON API used for programmatic login."""
    try:
        username = request.form.get('username')
        password = request.form.get('password')

        if not username or not password:
            return jsonify({"status": 2, "jwt": "NULL"}), 200

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM users WHERE username = %s", (username,))
        row = cursor.fetchone()
        conn.close()

        if not row:
            return jsonify({"status": 2, "jwt": "NULL"}), 200

        stored_hash = row[0]

        if bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8")):
            token = generate_jwt(username, secret_key)
            return jsonify({"status": 1, "jwt": token}), 200
        else:
            return jsonify({"status": 2, "jwt": "NULL"}), 200

    except Exception:
        return jsonify({"status": 2, "jwt": "NULL"}), 200



@app.route('/clock_in', methods=['POST'])
def clock_in():
    """Clock in the current user if they are not already clocked in and update database."""
    jwt = session.get('jwt')
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for('login_page'))

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""SELECT id FROM timeslots WHERE user_id =
                                ( SELECT id FROM users WHERE username = %s ) AND clock_out IS NULL""", (username,))
        if cursor.fetchone():
            conn.close()
            flash("You're already clocked in.", "error")
            return redirect(url_for('dashboard'))

        cursor.execute("""INSERT INTO timeslots (user_id, clock_in) VALUES
            (( SELECT id FROM users WHERE username = %s ), %s )""", (username, datetime.now(tz=ZoneInfo("UTC"))))
        conn.commit()
        conn.close()
        flash("Clocked in.", "success")
        return redirect(url_for('dashboard'))
    except Exception:
        flash("Unable to clock in. Please try again.", "error")
        return redirect(url_for('dashboard'))

@app.route('/clock_out', methods=['POST'])
def clock_out():
    """Clock out the current user if they are clocked in and update database."""
    jwt = session.get('jwt')
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for('login_page'))

    try:
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("""UPDATE timeslots SET clock_out = %s WHERE
            user_id = ( SELECT id FROM users WHERE username = %s ) AND
            clock_out IS NULL""", (datetime.now(tz=ZoneInfo("UTC")), username))

        if cursor.rowcount == 0:
            conn.close()
            flash("You're not currently clocked in.", "error")
            return redirect(url_for('dashboard'))

        conn.commit()
        conn.close()
        flash("Clocked out.", "success")
        return redirect(url_for('dashboard'))
    except Exception:
        flash("Unable to clock out. Please try again.", "error")
        return redirect(url_for('dashboard'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        ok, status, message = user_creation_check(request.form)
        if ok:
            flash(message, "success")
            return redirect(url_for('login_page'))
        flash(message, "error")
        return redirect(url_for('register'))

    return render_template("register.html")

@app.route('/login_page', methods=['GET', 'POST'])
def login_page():
    """Render the login page and handle login form submissions."""
    if request.method == 'POST':
        response, status = login()
        data = response.get_json()

        if data.get("status") == 1:
            session["jwt"] = data["jwt"]
            username = verify_jwt(data["jwt"])
            session["role"] = get_role(username) or "employee"
            return redirect(url_for('dashboard'))

        flash("Incorrect username or password.", "error")
        return redirect(url_for('login_page'))

    return render_template("login.html")

@app.route('/logout')
def logout():
    session.clear()
    flash("You've been logged out.", "success")
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    """Main dashboard page for employees and admins."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    try:
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("SELECT role FROM users WHERE username = %s", (username,))
        role = cursor.fetchone()[0]
        session["role"] = role

        cursor.execute("""SELECT clock_in, clock_out FROM timeslots
                WHERE user_id = (SELECT id FROM users WHERE username = %s)
                ORDER BY id DESC LIMIT 1""", (username,))
        last = cursor.fetchone()

        last_action = None
        last_time = None

        if last:
            if last[1] is None:
                last_action = "Clocked In"
                last_time = convert_to_eastern(last[0])
            else:
                last_action = "Clocked Out"
                last_time = convert_to_eastern(last[1])

        conn.close()
        return render_template("dashboard.html",
                            username=username,
                            role=role,
                            last_action=last_action,
                            last_time=last_time
                            )
    except Exception:
        return "Error loading dashboard"

@app.route('/view_times')
def view_times():
    """Page for admins to view all clock-in/out times."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT role FROM users WHERE username = %s", (username,))
    role = cur.fetchone()[0]
    if role != "admin":
        conn.close()
        return "Forbidden", 403

    cur.execute("""SELECT u.first_name || ' ' || u.last_name AS name, t.clock_in, t.clock_out
        FROM timeslots t JOIN users u ON t.user_id = u.id ORDER BY t.clock_in DESC""")

    rows = [
        {"name": r[0], "clock_in": r[1], "clock_out": r[2]}
        for r in cur.fetchall()
    ]

    conn.close()
    return render_template(
        "dashboard.html",
        username=username,
        role=role,
        times=rows
    )

@app.template_filter('to_est')
def to_est_filter(utc_str):
    return convert_to_eastern(utc_str)

@app.route('/activity')
def activity_page():
    """Page for admins to assign activities to shifts."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT role FROM users WHERE username=%s", (username,))
    role = cursor.fetchone()[0]
    if role != "admin":
        conn.close()
        return "Forbidden", 403

    cursor.execute("SELECT id, first_name || ' ' || last_name FROM users WHERE role='employee'")
    students = cursor.fetchall()

    cursor.execute("SELECT id, name FROM activities")
    activities = cursor.fetchall()

    conn.close()

    return render_template(
        "activity.html",
        students=students,
        activities=activities
    )

@app.route('/get_shifts/<int:user_id>')
def get_shifts(user_id):
    """Get all shifts for a given user as JSON. Only accessible to admins."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return jsonify({"error": "unauthorized"}), 401

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
                SELECT t.id,
                       t.clock_in,
                       t.clock_out,
                       sa.activity_id
                FROM timeslots t
                         LEFT JOIN shift_activities sa ON sa.timeslot_id = t.id
                WHERE t.user_id = %s
                ORDER BY t.clock_in DESC
                """, (user_id,))

    rows = [
        {
            "id": r[0],
            "clock_in": convert_to_eastern(r[1]),
            "clock_out": convert_to_eastern(r[2]),
            "activity_id": r[3]
        }
        for r in cur.fetchall()
    ]

    conn.close()
    return jsonify(rows)

@app.route('/save_activities_bulk', methods=['POST'])
def save_activities_bulk():
    """Save multiple shift activities at once. Expects a JSON array of objects with timeslot_id and activity_id."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return jsonify({"status": "unauthorized"}), 401

    data = request.json  # [{timeslot_id, activity_id}, ...]

    conn = get_db()
    cur = conn.cursor()

    for row in data:
        cur.execute("""
            INSERT INTO shift_activities (timeslot_id, activity_id)
            VALUES (%s, %s) ON CONFLICT (timeslot_id) DO UPDATE SET activity_id = EXCLUDED.activity_id
        """, (row["timeslot_id"], row["activity_id"]))

    conn.commit()
    conn.close()

    return jsonify({"status": "ok"})

@app.route('/export_activities')
def export_activities():
    """Export all activities for a given user as a CSV file. Only accessible to admins."""
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cur = conn.cursor()

    # Verify admin
    cur.execute("SELECT role FROM users WHERE username=%s", (username,))
    role = cur.fetchone()[0]
    if role != "admin":
        conn.close()
        return "Forbidden", 403

    user_id = request.args.get("user_id", type=int)
    if not user_id:
        conn.close()
        return "Please select an employee to export.", 400

    cur.execute("""
        SELECT
            u.first_name || ' ' || u.last_name AS name,
            t.clock_in,
            t.clock_out,
            a.name AS activity
        FROM timeslots t
        JOIN users u ON u.id = t.user_id
        LEFT JOIN shift_activities sa ON sa.timeslot_id = t.id
        LEFT JOIN activities a ON a.id = sa.activity_id
        WHERE t.user_id = %s
        ORDER BY t.clock_in DESC
    """, (user_id,))

    rows = cur.fetchall()

    cur.execute("SELECT first_name || '_' || last_name FROM users WHERE id = %s", (user_id,))
    name_row = cur.fetchone()
    filename_slug = re.sub(r'[^A-Za-z0-9_]', '', name_row[0]) if name_row else str(user_id)

    conn.close()

    def generate():
        yield "Name,Clock In,Clock Out,Activity\n"
        for r in rows:
            yield f"{r[0]},{r[1]},{r[2]},{r[3]}\n"

    return app.response_class(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=activities_{filename_slug}.csv"}
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

