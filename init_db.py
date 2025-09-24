import sqlite3
import csv
import os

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

# Create the 'users' table with a primary key, username, password, and balance.
# The 'balance' column is set to REAL to store floating-point numbers.
c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        balance REAL NOT NULL
    )
''')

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
                              (account_id, username, password, balance))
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
