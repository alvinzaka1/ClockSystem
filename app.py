import os
import re
import hmac
import json
import base64
import psycopg2
from flask import Flask, request, jsonify, render_template, redirect, url_for, session
import bcrypt
import time
from datetime import datetime
from zoneinfo import ZoneInfo

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret")
secret_key = os.environ.get("JWT_SECRET", "dev-jwt-secret")
admin_key = os.environ.get("ADMIN_REGISTRATION_CODE")

# Taken from my previous code in project 2
def get_db():
    return psycopg2.connect(
        #os.environ["DATABASE_URL"]
        host=os.environ["DB_HOST"],
        port=os.environ["DB_PORT"],
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"]
    )

# Taken from my previous code in project 2
def validate_password(password, first_name, last_name, username):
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

# Taken from my previous code in project 2
def generate_jwt(username, secret):
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"username": username, "exp": int(time.time()) + 3600}

    header_json = json.dumps(header)
    payload_json = json.dumps(payload)

    header_b64 = base64.urlsafe_b64encode(header_json.encode()).decode()
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).decode()

    message = f"{header_b64}.{payload_b64}"
    signature = hmac.new(secret.encode(), message.encode(), "sha256").hexdigest()
    return f"{message}.{signature}"

# Taken from my previous code in project 2
def verify_jwt(token):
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
    if utc_str is None:
        return None
    eastern = utc_str.astimezone(ZoneInfo("America/New_York"))
    return eastern.strftime('%Y-%m-%d %I:%M %p')

@app.route('/', methods=['GET', 'POST'])
def index():
    return render_template("home.html")

@app.route('/create_user', methods=(['POST']))
def create_user():
    required = ['first_name', 'last_name', 'username', 'email_address', 'password']
    for field in required:
        if field not in request.form:
            print("Missing field:", field)
            return jsonify({"status": 4, "error": f"Missing {field}"}), 400

    first_name = request.form['first_name']
    last_name = request.form['last_name']
    username = request.form['username']
    email_address = request.form['email_address']
    password = request.form['password']
    admin_code = request.form.get('admin_code', '').strip()

    role = "employee"
    if admin_code:
        if admin_code == admin_key:
            role = 'admin'
        else:
            print("CREATE_USER STATUS_ADMIN_ERROR:", 4)
            return jsonify({"status": 4, "Admin_Error": "Incorrect Admin Key"}), 200

    if not validate_password(password, first_name, last_name, username):
        print("CREATE_USER STATUS_PASSWORD:", 4)
        return jsonify({"status": 4, "pass_hash": "NULL"}), 200

    password_bytes = password.encode("utf-8")
    pass_hash = bcrypt.hashpw(password_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            print("CREATE_USER STATUS_USERNAME:", 2)
            return jsonify({"status": 2, "error": "Username exists"}), 200

        cursor.execute("SELECT email_address FROM users WHERE email_address = %s", (email_address,))
        if cursor.fetchone():
            print("CREATE_USER STATUS_EMAIL:", 3)
            return jsonify({"status": 3, "error": "Email exists"}), 200

        cursor.execute("INSERT INTO users (first_name, last_name, username, email_address, password_hash, role) VALUES (%s, %s, %s, %s, %s, %s)",
                       (first_name, last_name, username, email_address, pass_hash, role))
        conn.commit()
        return redirect(url_for("login_page"))

    except Exception as e:
        conn.rollback()
        print("CREATE_USER ERROR:", e)
        return jsonify({"status": 4, "error": str(e)}), 500
    finally:
        conn.close()

# Taken from my previous code in project 2
@app.route('/login', methods=(['POST']))
def login():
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

    except Exception as e:
        return jsonify({"status": 2, "jwt": "NULL"}), 200

#@limiter.limit("5/minute")
@app.route('/clock_in', methods=(['POST']))
def clock_in():
    jwt = session.get('jwt')
    username = verify_jwt(jwt)
    if not username:
        return jsonify({"status": 2, "Error": "Unauthorized"}), 401

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""SELECT id FROM timeslots WHERE user_id = 
                                ( SELECT id FROM users WHERE username = %s ) AND clock_out IS NULL""", (username,))
        if cursor.fetchone():
            return jsonify({"status": 2, "clocked in": "Already clocked in"}), 400

        cursor.execute("""INSERT INTO timeslots (user_id, clock_in) VALUES 
            (( SELECT id FROM users WHERE username = %s ), %s )""", (username, datetime.now(tz=ZoneInfo("UTC"))))
        conn.commit()
        conn.close()
        #return jsonify({"status": 1, "clocked in": "Clocked in"}), 200
        return redirect(url_for('dashboard'))
    except Exception as e:
        return jsonify({"status": 2, "clocked in": "Unable to clock in"}), 400

@app.route('/clock_out', methods=(['POST']))
def clock_out():
    jwt = session.get('jwt')
    username = verify_jwt(jwt)
    if not username:
        return jsonify({"status": 2, "Error": "Unauthorized"}), 401

    try:
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("""UPDATE timeslots SET clock_out = %s WHERE 
            user_id = ( SELECT id FROM users WHERE username = %s ) AND 
            clock_out IS NULL""", (datetime.now(tz=ZoneInfo("UTC")), username))

        if cursor.rowcount == 0:
            return jsonify({"status": 2, "clocked out": "Not clocked in"}), 400

        conn.commit()
        conn.close()
        #return jsonify({"status": 1, "clocked out": "Clocked out"}), 200
        return redirect(url_for('dashboard'))
    except Exception as e:
        return jsonify({"status": 2, "clocked out": "Unable to clock out"}), 400

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        return create_user()

    return render_template("register.html")

@app.route('/login_page', methods=['GET', 'POST'])
def login_page():
    if request.method == 'POST':
        response, status = login()
        data = response.get_json()

        if data.get("status") == 1:
            session["jwt"] = data["jwt"]
            return redirect(url_for('dashboard'))

        return "Login failed", 401

    return render_template("login.html")

@app.route('/dashboard')
def dashboard():
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    try:
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("SELECT role FROM users WHERE username = %s", (username,))
        role = cursor.fetchone()[0]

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
                            role = role,
                            last_action=last_action,
                            last_time=last_time
                            )
    except Exception as e:
        return "Error loading dashboard"

@app.route('/view_times')
def view_times():
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT role FROM users WHERE username = %s", (username,))
    role = cur.fetchone()[0]
    if role != "admin":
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
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cursor = conn.cursor()

    # Verify admin
    cursor.execute("SELECT role FROM users WHERE username=%s", (username,))
    role = cursor.fetchone()[0]
    if role != "admin":
        return "Forbidden", 403

    # Students
    cursor.execute("SELECT id, first_name || ' ' || last_name FROM users WHERE role='employee'")
    students = cursor.fetchall()

    # Activities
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
    jwt = session.get("jwt")
    username = verify_jwt(jwt)
    if not username:
        return redirect(url_for("login_page"))

    conn = get_db()
    cur = conn.cursor()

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
        ORDER BY t.clock_in DESC
    """)

    rows = cur.fetchall()
    conn.close()

    def generate():
        yield "Name,Clock In,Clock Out,Activity\n"
        for r in rows:
            yield f"{r[0]},{r[1]},{r[2]},{r[3]}\n"

    return app.response_class(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=activities.csv"}
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

