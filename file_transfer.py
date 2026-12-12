# file_transfer.py
# milestone 5, main.py and network.py already call these two functions
import os
from network import send_json, recv_json


def send_file(tls_socket, peer_email, path):
    # tls_socket already mutually authenticated to peer_email
    if not os.path.isfile(path):
        print("  File not found.")
        return False

    # first message has to be type file_request so receiver routes it to receive_file
    send_json(tls_socket, {
        "type": "file_request",
        "filename": os.path.basename(path),
        "size": os.path.getsize(path)
    })

    reply = recv_json(tls_socket)
    if reply.get("type") != "file_accept":
        print("  Contact has declined the transfer request.")
        return False
    print("  Contact has accepted the transfer request.")

    # TODO milestone 5: send file contents, seq numbers, verify on other end
    print("  File transfer not implemented yet.")
    return False


def receive_file(tls_socket, contact, request, ask):
    # contact is verified and in our contacts, request is the file_request dict
    question = f"Contact '{contact['name']} <{contact['email']}>' is sending a file. Accept (y/n)?"
    if not ask(question):
        send_json(tls_socket, {"type": "file_decline"})
        return

    send_json(tls_socket, {"type": "file_accept"})

    # TODO milestone 5: receive contents, save with os.path.basename(request["filename"])
