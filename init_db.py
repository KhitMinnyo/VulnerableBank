import sqlite3
import csv
import os
import hashlib

# Define the database file path
db_file = 'bank.db'

# Check if the database file already exists and remove it to start with a clean slate
if os.path.exists(db_file):
    os.remove(db_file)
    print(f"Existing {db_file} removed.")

# Establish a connection to the SQLite database.
# This will create the 'bank.db' file if it doesn't exist.
conn = sqlite3.connect(db_file)
c = conn.cursor()

# Create the 'users' table with a primary key, username, password, balance and avatar.
# The 'balance' column is set to REAL to store floating-point numbers.
c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        balance REAL NOT NULL,
        avatar TEXT
    )
''')

# Create the 'transactions' table used by the transfer history.
c.execute('''
    CREATE TABLE transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_id INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        amount REAL NOT NULL,
        note TEXT
    )
''')

# VULN: Weak password storage (lab) - passwords are stored as unsalted MD5 hashes.
# Fixed version: werkzeug.security.generate_password_hash(password)
def md5_hash(value):
    return hashlib.md5(value.encode('utf-8')).hexdigest()

# Read user data from 'users.txt' and insert it into the database.
try:
    with open('users.txt', 'r') as f:
        # Use csv.reader to correctly parse the comma-separated values,
        # handling various line endings and empty lines.
        reader = csv.reader(f)
        for i, row in enumerate(reader):
            # Skip empty rows and lines that start with a '#' (comments).
            if row and not row[0].startswith('#'):
                try:
                    # Strip any leading/trailing whitespace from the data.
                    username = row[0].strip()
                    password = row[1].strip()
                    account_id = int(row[2].strip())

                    # Assign a balance based on the account ID.
                    # Accounts 1-10 are for "top users" with large balances.
                    # Other accounts receive a standard balance.
                    if 1 <= account_id <= 10:
                        balance = 1000000000.00
                    else:
                        balance = 100.00

                    # Insert the user's information into the 'users' table.
                    c.execute("INSERT INTO users (id, username, password, balance) VALUES (?, ?, ?, ?)",
                              (account_id, username, md5_hash(password), balance))
                except (ValueError, IndexError):
                    print(f"Skipping malformed row on line {i+1}: {row}. Please ensure each line has a username, password, and account ID, separated by commas.")
                    continue

    # Commit all changes to the database and close the connection.
    conn.commit()
    conn.close()
    print("Database initialization successful. A 'bank.db' file has been created.")

# Handle file-related errors.
except FileNotFoundError:
    print("Error: 'users.txt' file not found. Please create the file with user credentials.")
except Exception as e:
    print(f"An error occurred: {e}")
