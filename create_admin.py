"""Create the first administrator account (command line only - the UI cannot create admins).

    python create_admin.py
"""
import getpass

from app import auth_service
from app.database import init_db


def main() -> None:
    init_db()
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip()
    password = getpass.getpass("Admin password (min 12 chars): ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match.")
    try:
        auth_service.create_admin(username, email, password)
    except auth_service.AuthError as e:
        raise SystemExit(f"Could not create admin: {e}")
    print("Admin created. You will set up two-factor authentication on first login.")


if __name__ == "__main__":
    main()
