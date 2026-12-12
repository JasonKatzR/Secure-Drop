# main.py
import os
import sys
import threading
import yaml
from accCreation import userExist, createUser
from login import verifyUser
from addContact import addContact, load_contacts, find_contact
import certUtils
import secure_channel as sc
import network
import file_transfer

class Prompter:
    # lets listener threads ask y/n while main loop is waiting on input()
    def __init__(self):
        self.ask_lock = threading.Lock()
        self.pending = None

    def ask(self, question, timeout=60):
        with self.ask_lock:
            event = threading.Event()
            self.pending = [event, None]
            print("\n" + question + " ", end="", flush=True)
            answered = event.wait(timeout)
            answer = self.pending[1]
            self.pending = None
            return answered and answer in ("y", "yes")

    def answer(self, line):
        pending = self.pending
        if pending is None or pending[1] is not None:
            return False
        pending[1] = line.strip().lower()
        pending[0].set()
        return True

def main():
    if not userExist():
        print("No users are registered with this client.")
        choice = input("Do you want to register a new user (y/n)? ").strip().lower()

        if choice == "y":
            if not createUser():
                sys.exit(1)
        else:
            print("Exiting SecureDrop.")
        sys.exit(0)

    while True:
        rawKey = verifyUser()
        if rawKey:
            aesKey = bytearray(rawKey)
            break
        print("Email and Password Combination Invalid.")

    try:
        with open("user.yaml", "r") as f:
            my_email = yaml.safe_load(f)["email"].strip().lower()

        cert_file, key_file, ca_file = certUtils.certPaths(my_email)
        for path in (cert_file, key_file, ca_file):
            if not os.path.isfile(path):
                print(f"Missing certificate file: {path}")
                sys.exit(1)

        if not certUtils.keyMatchesCert(key_file, cert_file):
            print("Private key does not match certificate.")
            sys.exit(1)

        if not certUtils.isCertValid(my_email, cert_file, ca_file):
            print("Certificate is expired, invalid, or not issued by the trusted Root CA.")
            sys.exit(1)

        server_ctx = sc.make_server_context(cert_file, key_file, ca_file)
        client_ctx = sc.make_client_context(cert_file, key_file, ca_file)
        prompter = Prompter()

        try:
            network.start_listener(server_ctx, my_email, bytes(aesKey), file_transfer.receive_file, prompter.ask)
            network.start_discovery_responder()
        except OSError as e:
            print(f"Could not start networking: {e}")
            sys.exit(1)

        print("Welcome to SecureDrop.")
        print('Type "help" For Commands.')

        while True:
            try:
                line = input("secure_drop> ")
            except EOFError:
                line = "exit"

            # answer to an incoming transfer, not a command
            if prompter.answer(line):
                continue

            parts = line.split(maxsplit=2)
            command = parts[0].lower() if parts else ""

            if command == "help":
                print('  "add"  -> Add a new contact')
                print('  "list" -> List all online contacts')
                print('  "send" -> Transfer file to contact')
                print('  "exit" -> Exit SecureDrop')

            elif command == "exit":
                sys.exit(0)

            elif command == "add":
                addContact(bytes(aesKey))

            elif command == "list":
                online = network.list_online(client_ctx, my_email, bytes(aesKey))
                if online:
                    print("  The following contacts are online:")
                    for contact in online:
                        print(f"  - {contact['name']} <{contact['email']}>")
                else:
                    print("  No contacts are online.")

            elif command == "send":
                if len(parts) != 3:
                    print("  Usage: send <email> <file path>")
                    continue
                email, path = parts[1].strip().lower(), parts[2]

                if find_contact(load_contacts(bytes(aesKey)), email) is None:
                    print("  Contact not found.")
                    continue

                tls_socket = network.connect_to_contact(client_ctx, email)
                if tls_socket is None:
                    print("  Contact is not online.")
                    continue

                try:
                    file_transfer.send_file(tls_socket, email, path)
                except sc.SecureChannelError as e:
                    print(f"  Transfer failed: {e}")
                finally:
                    tls_socket.close()

            elif command:
                print('  Unknown command. Type "help" For Commands.')
    finally:
        for i in range(len(aesKey)):
            aesKey[i] = 0


if __name__ == "__main__":
    main()