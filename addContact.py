import os
import yaml
from crypto_utils import encrypt, decrypt


def load_contacts(key):
    with open("user.yaml", "r") as f:
        data = yaml.safe_load(f)

    if ("contacts" not in data):
        return []
    return yaml.safe_load(decrypt(bytes.fromhex(data["contacts"]), key).decode("utf-8"))


def find_contact(contacts, email):
    for contact in contacts:
        if contact["email"] == email:
            return contact
    return None


def addContact(key):
    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip()

    with open("user.yaml", "r") as f:
        data = yaml.safe_load(f)

    # email is the id, same email overwrites
    contacts = [c for c in load_contacts(key) if c["email"] != email]
    contacts.append({"name": name, "email": email})
    data["contacts"] = encrypt(bytes(yaml.safe_dump(contacts), "utf-8"), key).hex()

    # write temp file then swap so listener never reads half a file
    with open("user.yaml.tmp", "w") as f:
        yaml.safe_dump(data, f)
    os.replace("user.yaml.tmp", "user.yaml")

    print("Contact Added.")
