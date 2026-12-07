from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from functools import wraps
import os
import sys
import subprocess

app = Flask(__name__)
# Key for Flask session 
app.secret_key = os.urandom(24)

# helper function for SQLite database 
def get_db_connection():
    conn = sqlite3.connect('bank.db')
    conn.row_factory = sqlite3.Row
    return conn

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
        password = request.form['password']
        
        # finding users
        conn = get_db_connection()
        # VULN: SQL Injection (lab) - user input is concatenated into the query.
        # Fixed version: conn.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        user = conn.execute(query).fetchone()
        conn.close()
        
        if user:
            session['logged_in'] = True
            session['username'] = user['username']
            session['account_id'] = user['id']
            return redirect(url_for('dashboard'))
        else:
            return render_template('index.html', error="Wrong credetials! Incorrect username or password.")
    return render_template('index.html')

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

    conn.close()
    
    if user:
        return render_template('dashboard.html', user=user, all_users=all_users)
    else:
        return "User not found."

# Vulnerable transfer
@app.route('/transfer', methods=['POST'])
@login_required
def transfer():
    from_id = request.form.get('from_account')
    to_id = request.form.get('to_account')
    amount = request.form.get('amount')
    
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
        conn.commit()
        
        # updating amount after transferring
        current_user_after_transfer = conn.execute("SELECT * FROM users WHERE id = ?", (session['account_id'],)).fetchone()
        
        conn.close()
        return f"Transfers success. Your current balance : {current_user_after_transfer['balance']}"
        
    except sqlite3.Error as e:
        conn.rollback()
        conn.close()
        return f"Transfer fails. Error: {str(e)}"

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    if not os.path.exists('templates'):
        os.makedirs('templates')
    
    # run init_db.py and check database 
    if not os.path.exists('bank.db'):
        print("Initializing database...")
        subprocess.run([sys.executable, 'init_db.py'], check=False)
    
    app.run(debug=True, port=8080)
