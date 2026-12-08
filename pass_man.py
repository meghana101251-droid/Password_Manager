
import os
import sys
import json
import base64
import secrets
import string
import tempfile
from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag


VAULT_FILE = Path(__file__).with_name("vault.enc")
VERSION = 1


# -------------------------------
# ENCRYPTION FUNCTIONS
# -------------------------------

def derive_key(master_password, salt):
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**15,
        r=8,
        p=1
    )
    return kdf.derive(master_password.encode("utf-8"))


def encode_data(data):
    return base64.b64encode(data).decode("ascii")


def decode_data(data):
    if not isinstance(data, str):
        raise ValueError("Invalid vault format")

    return base64.b64decode(data, validate=True)


# -------------------------------
# VAULT FUNCTIONS
# -------------------------------

def save_vault(master_password, passwords, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)

    key = derive_key(master_password, salt)

    nonce = secrets.token_bytes(12)

    aes = AESGCM(key)

    plaintext = json.dumps(
        passwords,
        ensure_ascii=False
    ).encode("utf-8")

    ciphertext = aes.encrypt(nonce, plaintext, None)

    vault_data = {
        "version": VERSION,
        "salt": encode_data(salt),
        "nonce": encode_data(nonce),
        "ciphertext": encode_data(ciphertext)
    }

    VAULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    fd, temp_name = tempfile.mkstemp(
        dir=str(VAULT_FILE.parent),
        prefix=".vault_",
        suffix=".tmp"
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(vault_data, file)

        os.replace(temp_name, VAULT_FILE)

    finally:
        if os.path.exists(temp_name):
            os.remove(temp_name)


def load_vault(master_password):
    if not VAULT_FILE.exists():
        raise FileNotFoundError("Vault does not exist")

    try:
        with open(VAULT_FILE, "r", encoding="utf-8") as file:
            vault_data = json.load(file)

        if not isinstance(vault_data, dict):
            raise ValueError("Invalid vault structure")

        if vault_data.get("version") != VERSION:
            raise ValueError("Unsupported vault version")

        salt = decode_data(vault_data["salt"])
        nonce = decode_data(vault_data["nonce"])
        ciphertext = decode_data(vault_data["ciphertext"])

        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError("Invalid encryption parameters")

        key = derive_key(master_password, salt)

        aes = AESGCM(key)

        plaintext = aes.decrypt(nonce, ciphertext, None)

        passwords = json.loads(plaintext.decode("utf-8"))

        if not isinstance(passwords, dict):
            raise ValueError("Invalid password database")

        return passwords, salt

    except InvalidTag:
        raise ValueError("Incorrect master password or corrupted vault")

    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Vault data is corrupted or invalid")

    except (ValueError, base64.binascii.Error):
        raise ValueError("Invalid vault encoding or data")


# -------------------------------
# MASTER PASSWORD
# -------------------------------

def authenticate():
    print("=" * 45)
    print("       SECURE PASSWORD MANAGER")
    print("=" * 45)

    if VAULT_FILE.exists():

        for attempt in range(3):
            master_password = getpass("Enter master password: ")

            if not master_password:
                print("Password cannot be empty.")
                continue

            try:
                passwords, salt = load_vault(master_password)
                print("\nAuthentication successful!")
                return master_password, passwords, salt

            except ValueError as error:
                print(f"\nAccess denied: {error}")

            except OSError as error:
                print(f"\nVault file error: {error}")
                sys.exit(1)

        print("\nMaximum attempts reached. Exiting.")
        sys.exit(1)

    else:
        print("\nNo existing vault found.")
        print("Create a new master password.")

        while True:
            master_password = getpass("Create master password: ")

            if len(master_password) < 12:
                print("Use at least 12 characters.")
                continue

            confirm_password = getpass("Confirm master password: ")

            if master_password != confirm_password:
                print("Passwords do not match.")
                continue

            passwords = {}
            salt = secrets.token_bytes(16)

            save_vault(master_password, passwords, salt)

            print("\nNew encrypted vault created!")
            return master_password, passwords, salt


# -------------------------------
# PASSWORD OPERATIONS
# -------------------------------

def add_password(passwords):
    website = input("Website/Application: ").strip()

    if not website:
        print("Website cannot be empty.")
        return

    username = input("Username/Email: ").strip()
    password = getpass("Account password: ")

    if not password:
        print("Account password cannot be empty.")
        return

    passwords[website] = {
        "username": username,
        "password": password
    }

    print("Password entry added successfully!")


def retrieve_password(passwords):
    website = input("Enter website: ").strip()

    if website in passwords:
        entry = passwords[website]

        print("\nWebsite:", website)
        print("Username:", entry["username"])
        print("Password:", entry["password"])

    else:
        print("No matching entry found.")


def delete_password(passwords):
    website = input("Enter website to delete: ").strip()

    if website in passwords:
        confirm = input(
            "Are you sure you want to delete this entry? (y/n): "
        ).strip().lower()

        if confirm == "y":
            del passwords[website]
            print("Entry deleted successfully!")
        else:
            print("Deletion cancelled.")

    else:
        print("Entry not found.")


def search_password(passwords):
    keyword = input("Enter website keyword: ").strip().lower()

    results = [
        website for website in passwords
        if keyword in website.lower()
    ]

    if results:
        print("\nSearch results:")

        for website in results:
            print("-", website)

    else:
        print("No matching websites found.")


def show_all_passwords(passwords):
    if not passwords:
        print("Your vault is empty.")
        return

    print("\nSaved Accounts:")

    for website, entry in passwords.items():
        print(
            f"Website: {website} | "
            f"Username: {entry['username']}"
        )


def generate_password():
    characters = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    password = "".join(
        secrets.choice(characters) for _ in range(20)
    )

    print("\nGenerated password:", password)


# -------------------------------
# MAIN MENU
# -------------------------------

def main():

    try:
        master_password, passwords, salt = authenticate()

    except FileNotFoundError:
        print("Vault file error.")
        sys.exit(1)

    except (OSError, ValueError) as error:
        print("Unable to initialize vault:", error)
        sys.exit(1)

    while True:

        print("\n" + "=" * 45)
        print("          PASSWORD MANAGER MENU")
        print("=" * 45)

        print("1. Add Password")
        print("2. Retrieve Password")
        print("3. Delete Password")
        print("4. Search Password")
        print("5. Show All Accounts")
        print("6. Generate Strong Password")
        print("7. Save and Exit")

        choice = input("\nEnter your choice: ").strip()

        try:

            if choice == "1":
                add_password(passwords)
                save_vault(master_password, passwords, salt)

            elif choice == "2":
                retrieve_password(passwords)

            elif choice == "3":
                delete_password(passwords)
                save_vault(master_password, passwords, salt)

            elif choice == "4":
                search_password(passwords)

            elif choice == "5":
                show_all_passwords(passwords)

            elif choice == "6":
                generate_password()

            elif choice == "7":
                save_vault(master_password, passwords, salt)
                print("\nVault saved successfully.")
                print("Thank you for using Password Manager!")
                break

            else:
                print("Invalid choice. Please try again.")

        except (OSError, ValueError) as error:
            print("Operation failed:", error)
            print("Please check your vault file and disk space.")

    master_password = None


if __name__ == "__main__":
    main()
