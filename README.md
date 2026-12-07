# Vulnerable Banking Web Application

This project is a simple, intentionally vulnerable web application built with Python and Flask. It is designed for educational purposes to demonstrate common web security flaws, specifically Insecure Direct Object Reference (IDOR) and Access Control vulnerabilities.

The application simulates a basic banking system with different user accounts, including a few high-value "top user" accounts and several low-value "regular user" accounts.

---

## Vulnerabilities Included

* Insecure Direct Object Reference (IDOR): The application relies on user-provided input (from_account ID) to perform a transfer without proper authorization checks. This allows a user to manipulate the from_account value and transfer money from an account they do not own.

* Access Control Flaw: "Top user" accounts (id 1-10 — E Corp / Deus Group characters) have insufficient access controls, allowing them to view all user account balances on the dashboard.

* SQL Injection: The login query concatenates user input. Fixed version: parameterized query.
* Weak password hashing: Passwords are stored as unsalted MD5. Fixed version: `werkzeug.security` (scrypt/bcrypt).
* Reflected XSS: The `error` query parameter on the login page is rendered unescaped.
* Stored XSS: Transfer notes are rendered unescaped on the dashboard.
* Mass Assignment: `/profile` writes any submitted field that matches a users column, including `balance`.
* Unrestricted File Upload: `/profile/avatar` accepts any file type and serves it from `static/uploads/`.
* Missing Authorization: `/admin/users` is reachable without login and exposes password hashes.
* Open Redirect: `/logout?next=` redirects to any URL.

Each lab vulnerability is marked with a `# VULN:` comment in `app.py`, with the fixed version noted next to it.

---

## Getting Started

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/KhitMinnyo/VulnerableBank.git
    cd VulnerableBank
    ```

2.  **Install dependencies:**
    ```bash
    pip3 install Flask
    # If you are using Kali Linux, use the following commands without pound sign character (#)
    # python -m venv venv
    # source venv/bin/activate
    # pip3 install Flask
    ```

3.  **Run the application:**
    ```bash
    python3 app.py
    ```
    The application will run on `http://127.0.0.1:8080`.

---
## Notice

Accounts are split by narrative role, not just balance tier:

* **id 1-10** ($1,000,000,000.00 each) — E Corp / Deus Group characters: `price`, `whiterose`, `zhang`, `tyrell`, `terry_colby`, `scott_knowles`, `susan_jacobs`, `ecorp_board1`, `ecorp_board2`, `deus_member1` (password: `evilcorp`). These are the wealthy targets.
* **id 101-110** ($100.00 each) — fsociety / non-wealthy characters: `elliot`, `darlene`, `angela`, `dom`, `mrrobot`, `leon`, `gideon`, `romero`, `mobley`, `trenton` (password: `fsociety`). These are the low-privilege attacker-side accounts.

You can use `price`'s account (id ≤ 10) for checking others only.
Then, use `elliot`'s account to test attacks — steal from a rich account via IDOR.

---
This application is for Educational Purpose Only. 

Happy hacking!