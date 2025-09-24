# Vulnerable Banking Web Application

This project is a simple, intentionally vulnerable web application built with Python and Flask. It is designed for educational purposes to demonstrate common web security flaws, specifically Insecure Direct Object Reference (IDOR) and Access Control vulnerabilities.

The application simulates a basic banking system with different user accounts, including a few high-value "top user" accounts and several low-value "regular user" accounts.

---

## Vulnerabilities Included

* Insecure Direct Object Reference (IDOR): The application relies on user-provided input (from_account ID) to perform a transfer without proper authorization checks. This allows a user to manipulate the from_account value and transfer money from an account they do not own.

* Access Control Flaw: The administrator account (elliot) has insufficient access controls, allowing it to view all user account balances on the dashboard.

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

You can use Elliot's account for checking others only.
Then, use "user1" account to test attacks.

---
This application is for Educational Purpose Only. 

Happy hacking!