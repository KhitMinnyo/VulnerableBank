from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from functools import wraps
import os
import sys
import subprocess
import hashlib

app = Flask(__name__)
# Key for Flask session
app.secret_key = os.urandom(24)

# Folder where user avatars are stored (served as static files)
UPLOAD_FOLDER = os.path.join(app.root_path, 'static', 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Columns of the users table that the profile form is allowed to write
USER_COLUMNS = ('username', 'password', 'balance')


# helper function for SQLite database
def get_db_connection():
    conn = sqlite3.connect('bank.db')
    conn.row_factory = sqlite3.Row
    return conn


# VULN: Weak password hashing (lab) - unsalted MD5.
# Fixed version: werkzeug.security.generate_password_hash / check_password_hash (scrypt/bcrypt).
def md5_hash(value):
    return hashlib.md5(value.encode('utf-8')).hexdigest()


# Check session
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# -----------------
# Routes
# -----------------

# login page
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_hash = md5_hash(request.form['password'])

        # finding users
        conn = get_db_connection()
        # VULN: SQL Injection (lab) - user input is concatenated into the query.
        # Fixed version: conn.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password_hash))
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password_hash}'"
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            session['logged_in'] = True
            session['username'] = user['username']
            session['account_id'] = user['id']
            return redirect(url_for('dashboard'))
        else:
            return render_template('index.html', error="Wrong credetials! Incorrect username or password.")

    # VULN: Reflected XSS (lab) - the 'error' query parameter is rendered unescaped.
    # Fixed version: remove |safe in index.html, or only show a fixed message.
    error = request.args.get('error')
    return render_template('index.html', error=error)


# account dashboard
@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session['account_id'],)).fetchone()

    # !!! SECURITY VULNERABILITY: Access Control
    # normally, every users should see only his/her own information
    # This is created to test. So, show others info .
    if session['account_id'] <= 10:
        all_users = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    else:
        all_users = [user]

    history = conn.execute(
        "SELECT * FROM transactions WHERE from_id = ? OR to_id = ? ORDER BY id DESC LIMIT 20",
        (session['account_id'], session['account_id'])
    ).fetchall()

    conn.close()

    if user:
        return render_template('dashboard.html', user=user, all_users=all_users, history=history)
    else:
        return "User not found."


# Vulnerable transfer
@app.route('/transfer', methods=['POST'])
@login_required
def transfer():
    from_id = request.form.get('from_account')
    to_id = request.form.get('to_account')
    amount = request.form.get('amount')
    # VULN: Stored XSS (lab) - the note is saved as-is and rendered unescaped on the dashboard.
    # Fixed version: escape on output (remove |safe in dashboard.html).
    note = request.form.get('note', '')

    # input validation
    try:
        from_id = int(from_id)
        to_id = int(to_id)
        amount = float(amount)
        if amount <= 0:
            return "Minimum ammount should be 1."
    except (ValueError, TypeError):
        return "Insufficient ammount or incorrect account number."

    conn = get_db_connection()

    # !!! SECURITY VULNERABILITY: Mass Assignment & IDOR
    #  'from_id' doesn't check info related with login account. (validation vuln)
    # hcakers can stole from other accounts by changing 'from_account' field
    # `from_account` can be been changable. it is related with Mass Assignment

    from_user = conn.execute("SELECT * FROM users WHERE id = ?", (from_id,)).fetchone()
    to_user = conn.execute("SELECT * FROM users WHERE id = ?", (to_id,)).fetchone()

    # The most important region of the labs
    # Login user can compromise 'from_id' without permission.

    if not from_user or not to_user:
        conn.close()
        return "Incorrect account number."

    if from_user['balance'] < amount:
        conn.close()
        return "Insufficient Balance"

    # Transferring
    try:
        conn.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, from_id))
        conn.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, to_id))
        conn.execute(
            "INSERT INTO transactions (from_id, to_id, amount, note) VALUES (?, ?, ?, ?)",
            (from_id, to_id, amount, note)
        )
        conn.commit()

        # updating amount after transferring
        current_user_after_transfer = conn.execute("SELECT * FROM users WHERE id = ?", (session['account_id'],)).fetchone()

        conn.close()
        return f"Transfers success. Your current balance : {current_user_after_transfer['balance']}"

    except sqlite3.Error as e:
        conn.rollback()
        conn.close()
        return f"Transfer fails. Error: {str(e)}"


# Profile update
@app.route('/profile', methods=['POST'])
@login_required
def update_profile():
    # VULN: Mass Assignment (lab) - every submitted field that matches a users column is written,
    # including 'balance', which should never be user-controlled.
    # Fixed version: only accept explicit fields such as 'username' and 'password'.
    updates = {}
    for key, value in request.form.items():
        if key not in USER_COLUMNS:
            continue
        if key == 'balance':
            try:
                value = float(value)
            except ValueError:
                return "Invalid balance value."
        elif key == 'password':
            value = md5_hash(value)
        updates[key] = value

    if updates:
        set_clause = ", ".join(f"{column} = ?" for column in updates)
        conn = get_db_connection()
        conn.execute(
            f"UPDATE users SET {set_clause} WHERE id = ?",
            (*updates.values(), session['account_id'])
        )
        conn.commit()
        conn.close()

        if 'username' in updates:
            session['username'] = updates['username']

    return redirect(url_for('dashboard'))


# Avatar upload
@app.route('/profile/avatar', methods=['POST'])
@login_required
def upload_avatar():
    file = request.files.get('avatar')
    if not file or file.filename == '':
        return redirect(url_for('dashboard'))

    # VULN: Unrestricted file upload (lab) - no extension, MIME, or content check,
    # and the original filename is kept. Files are served from /static/uploads.
    # Fixed version: allowlist extensions (e.g. png/jpg), verify content, rename with uuid.
    filename = os.path.basename(file.filename)
    file.save(os.path.join(UPLOAD_FOLDER, filename))

    conn = get_db_connection()
    conn.execute("UPDATE users SET avatar = ? WHERE id = ?", (filename, session['account_id']))
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


# Admin page
@app.route('/admin/users')
def admin_users():
    # VULN: Missing authorization (lab) - no login or admin role check.
    # Fixed version: @login_required plus a role check for admin accounts.
    conn = get_db_connection()
    users = conn.execute("SELECT id, username, password, balance FROM users ORDER BY id").fetchall()
    conn.close()
    return render_template('admin.html', users=users)


@app.route('/logout')
def logout():
    session.clear()
    # VULN: Open redirect (lab) - 'next' is not validated.
    # Fixed version: accept only relative paths, e.g. if next_url.startswith('/') and not next_url.startswith('//').
    next_url = request.args.get('next')
    if next_url:
        return redirect(next_url)
    return redirect(url_for('login'))


if __name__ == '__main__':
    if not os.path.exists('templates'):
        os.makedirs('templates')

    # run init_db.py and check database
    if not os.path.exists('bank.db'):
        print("Initializing database...")
        subprocess.run([sys.executable, 'init_db.py'], check=False)

    app.run(debug=True, port=8080)
