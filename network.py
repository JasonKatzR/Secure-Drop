# network.py
import json
import os
import socket
import threading
import time

import secure_channel as sc
from addContact import load_contacts, find_contact

UDP_PORT = int(os.environ.get("SECUREDROP_UDP_PORT", 5001))
TLS_PORT = int(os.environ.get("SECUREDROP_TLS_PORT", 5002))
# only for running several clients on one machine, ip:port list to probe instead of broadcast
DISCOVER_TARGETS = os.environ.get("SECUREDROP_DISCOVER", "")
DISCOVER_TIME = 1.5
REPLY_TIMEOUT = 5

PROBE = b"SECUREDROP_DISCOVER"
REPLY = b"SECUREDROP_HERE"


def send_json(tls_socket, obj):
    sc.send_msg(tls_socket, json.dumps(obj).encode("utf-8"))


def recv_json(tls_socket):
    try:
        obj = json.loads(sc.recv_msg(tls_socket).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise sc.SecureChannelError("bad message")
    if not isinstance(obj, dict):
        raise sc.SecureChannelError("bad message")
    return obj


def start_discovery_responder():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", UDP_PORT))

    def loop():
        while True:
            try:
                data, addr = sock.recvfrom(1024)
            except OSError:
                continue
            # no names in discovery, identity only gets checked over tls
            if data == PROBE:
                try:
                    sock.sendto(REPLY + b" " + str(TLS_PORT).encode(), addr)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()


def discover():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 0))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    if DISCOVER_TARGETS:
        targets = []
        for t in DISCOVER_TARGETS.split(","):
            host, port = t.strip().rsplit(":", 1)
            targets.append((host, int(port)))
    else:
        targets = [("255.255.255.255", UDP_PORT)]

    for target in targets:
        try:
            sock.sendto(PROBE, target)
        except OSError:
            pass

    peers = set()
    sock.settimeout(0.2)
    deadline = time.monotonic() + DISCOVER_TIME
    while time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(1024)
        except OSError:
            continue
        parts = data.split(b" ")
        if len(parts) == 2 and parts[0] == REPLY and parts[1].isdigit():
            port = int(parts[1])
            if 0 < port < 65536:
                peers.add((addr[0], port))
    sock.close()
    return peers


def start_listener(server_ctx, my_email, key, file_handler, ask):
    tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # let restarted client reuse the port
    if os.name != 'nt':
        tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_socket.bind(("0.0.0.0", TLS_PORT))
    tcp_socket.listen(10)

    def loop():
        while True:
            try:
                client_socket, _ = tcp_socket.accept()
            except OSError:
                continue
            threading.Thread(
                    target=handle_peer,
                    args=(server_ctx, client_socket, my_email, key, file_handler, ask),
                    daemon=True
            ).start()

    threading.Thread(target=loop, daemon=True).start()
    return tcp_socket


def handle_peer(server_ctx, client_socket, my_email, key, file_handler, ask):
    try:
        tls_socket, peer = sc.accept_secure(server_ctx, client_socket)
    except sc.SecureChannelError:
        return

    try:
        contact = find_contact(load_contacts(key), peer)
        # only answer people we added, everyone else gets nothing back
        if peer == my_email or contact is None:
            return

        tls_socket.settimeout(REPLY_TIMEOUT)
        msg = recv_json(tls_socket)
        tls_socket.settimeout(None)

        if msg.get("type") == "list_query":
            send_json(tls_socket, {"type": "list_reply"})
        elif msg.get("type") == "file_request":
            file_handler(tls_socket, contact, msg, ask)
    except (sc.SecureChannelError, OSError):
        pass
    finally:
        tls_socket.close()


def list_online(client_ctx, my_email, key):
    contacts = load_contacts(key)
    online = []

    for ip, port in discover():
        try:
            tls_socket, peer = sc.secure_connect(ip, port, client_ctx)
        except sc.SecureChannelError:
            continue

        try:
            contact = find_contact(contacts, peer)
            # skip ourselves, people we didnt add, and duplicates
            if peer == my_email or contact is None or contact in online:
                continue
            tls_socket.settimeout(REPLY_TIMEOUT)
            send_json(tls_socket, {"type": "list_query"})
            # no reply means they didnt add us back
            if recv_json(tls_socket).get("type") == "list_reply":
                online.append(contact)
        except (sc.SecureChannelError, OSError):
            pass
        finally:
            tls_socket.close()

    return online


def connect_to_contact(client_ctx, email):
    for ip, port in discover():
        try:
            tls_socket, _ = sc.secure_connect(ip, port, client_ctx, expected_email=email)
            return tls_socket
        except sc.SecureChannelError:
            continue
    return None
