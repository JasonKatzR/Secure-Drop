import yaml
from crypto_utils import encrypt, decrypt

def addContact(key):
    name = input("Enter Full Name: ")
    email = input("Enter Email Adress: ")
    ip = input("Enter IP Address: ")

    with open("user.yaml", "r") as f:
        data = yaml.safe_load(f)

    if ("contacts" in data):
        contacts = yaml.safe_load(decrypt(bytes.fromhex(data["contacts"]), key).decode("utf-8"))
    else:
        contacts = []

    contacts.append({"name": name, "email": email, "ip": ip})
    
    data["contacts"] = encrypt(bytes(yaml.safe_dump(contacts), "utf-8"), key).hex()
    
    with open("user.yaml", "w") as f:
        yaml.safe_dump(data, f)

    print("Contact Added.")