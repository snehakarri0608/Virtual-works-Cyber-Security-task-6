"""Login System with Attempt Limit

- Register users (passwords are stored as salted hashes, never as plain text)
- Login allows only 3 failed attempts, then the account is locked for 30 seconds
- Every login attempt is written to login_attempts.log
"""
import getpass
import hashlib
import hmac
import json
import os
import time
from datetime import datetime

USERS_FILE = "users.json"
LOG_FILE = "login_attempts.log"
MAX_ATTEMPTS = 3
LOCK_SECONDS = 30


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


def load_users():
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE) as f:
            return json.load(f)
    return {}


def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2)


def log_attempt(username, success):
    status = "SUCCESS" if success else "FAILED"
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} | {username} | {status}\n")


def register(users, username, password):
    if not username or not password:
        return False, "Username and password cannot be empty."
    if username in users:
        return False, "That username is already taken."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    salt = os.urandom(16)
    users[username] = {"salt": salt.hex(), "hash": hash_password(password, salt)}
    save_users(users)
    return True, "Account created."


def verify(users, username, password):
    user = users.get(username)
    if not user:
        return False
    salt = bytes.fromhex(user["salt"])
    return hmac.compare_digest(user["hash"], hash_password(password, salt))


def login(users, locked_until):
    username = input("Username: ").strip()
    if time.time() < locked_until.get(username, 0):
        wait = int(locked_until[username] - time.time())
        print(f"Account locked. Try again in {wait} seconds.")
        return False

    for attempt in range(1, MAX_ATTEMPTS + 1):
        password = getpass.getpass("Password: ")
        if verify(users, username, password):
            log_attempt(username, True)
            print(f"\nLogin successful. Welcome, {username}!")
            return True
        log_attempt(username, False)
        left = MAX_ATTEMPTS - attempt
        # Same message for wrong user or wrong password, so attackers learn nothing
        print(f"Invalid username or password. {left} attempt(s) left.")

    locked_until[username] = time.time() + LOCK_SECONDS
    print(f"Too many failed attempts. Account locked for {LOCK_SECONDS} seconds.")
    return False


if __name__ == "__main__":
    users = load_users()
    locked_until = {}
    while True:
        print("\n=== Login System ===")
        print("1. Register\n2. Login\n3. Quit")
        choice = input("Choose: ").strip()
        if choice == "1":
            name = input("New username: ").strip()
            pw = getpass.getpass("New password (min 8 characters): ")
            ok, msg = register(users, name, pw)
            print(msg)
        elif choice == "2":
            login(users, locked_until)
        elif choice == "3":
            print("Goodbye!")
            break
        else:
            print("Invalid choice.")
