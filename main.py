# main.py
import sys
import yaml
from accCreation import userExist, createUser
from login import verifyUser
from addContact import addContact
from crypto_utils import encrypt, decrypt
import network

def main():
    if not userExist():
        createUser()
        sys.exit(1)
        
    aesKey = verifyUser()
    if not aesKey:
        print("Email and Password Combination Invalid.")
        sys.exit(1)
        
   
    with open("user.yaml", "r") as f:
        data = yaml.safe_load(f)
        my_name = data["full_name"]

    print("Welcome to SecureDrop.")
    print('Type "help" For Commands.')

    while (True):
        command = input("secure_drop> ").strip().lower()

        if (command == "help"):
            print("'add' -> Add a new contact")
            print("'list' -> List all online contacts")
            print("'exit' -> Exit SecureDrop")

        elif (command == "exit"):
            sys.exit(0)

        elif (command == "add"):
            addContact(aesKey)

        elif (command == "list"):
            with open("user.yaml", "r") as f:
                data = yaml.safe_load(f)

            if ("contacts" not in data):
                print("You have no contacts.")
                continue

           
            contacts = yaml.safe_load(decrypt(bytes.fromhex(data["contacts"]), aesKey).decode("utf-8"))

          
            print("Checking network...")
            online_names = network.check_online(contacts, my_name, aesKey)

            print("\n--- Contact List ---")
            for person in contacts:
                
                if person["name"] in online_names:
                    print(f"[ONLINE] {person['name']}")
                else:
                    print(f"[OFFLINE] {person['name']}")
            print("--------------------\n")

if __name__ == "__main__":
    main()