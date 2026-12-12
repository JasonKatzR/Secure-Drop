# secure_channel.py
import os
import socket
import ssl
import struct

HANDSHAKE_TIMEOUT = 10
MAX_MSG_SIZE = 16 * 1024 * 1024  # 16 MB per message


class SecureChannelError(Exception):
    pass


def cert_paths(email, cert_dir="."):
    # files named <email>.crt, <email>.key, plus ca.crt
    return (os.path.join(cert_dir, f"{email}.crt"),
            os.path.join(cert_dir, f"{email}.key"),
            os.path.join(cert_dir, "ca.crt"))


def check_own_cert(email, cert_file):
    # our cert has to be for the email we logged in with
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    with open(cert_file, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return len(names) == 1 and names[0].value == email


def get_peer_email(tls_socket):
    cert = tls_socket.getpeercert()
    if not cert:
        return None
    # should look like ((('commonName', 'alice@test.com'),),)
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def make_server_context(cert_file, key_file, ca_file):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    # tls 1.3 encrypts certs too, sniffer cant see emails
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=ca_file)
    return context


def make_client_context(cert_file, key_file, ca_file):
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # check email instead of hostname
    context.check_hostname = False
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def accept_secure(server_context, client_socket):
    client_socket.settimeout(HANDSHAKE_TIMEOUT)  # stall handshake prevention
    try:
        tls_socket = server_context.wrap_socket(client_socket, server_side=True)
    except (ssl.SSLError, OSError) as e:
        client_socket.close()
        raise SecureChannelError(f"handshake failed: {e}")

    peer = get_peer_email(tls_socket)
    if peer is None:
        tls_socket.close()
        raise SecureChannelError("peer cert has no email")

    tls_socket.settimeout(None)
    return tls_socket, peer


def secure_connect(ip, port, client_context, expected_email=None):
    try:
        tcp_socket = socket.create_connection((ip, port), timeout=HANDSHAKE_TIMEOUT)
    except OSError as e:
        raise SecureChannelError(f"could not connect to {ip}:{port}: {e}")

    try:
        tls_socket = client_context.wrap_socket(tcp_socket)
    except (ssl.SSLError, OSError) as e:
        tcp_socket.close()
        raise SecureChannelError(f"handshake failed: {e}")

    peer = get_peer_email(tls_socket)
    # make sure cert email matches who we wanted
    if peer is None or (expected_email is not None and peer != expected_email):
        tls_socket.close()
        raise SecureChannelError(f"expected {expected_email} but peer is {peer}")

    tls_socket.settimeout(None)
    return tls_socket, peer


def _recv_exact(tls_socket, n):
    data = b""
    while len(data) < n:
        try:
            chunk = tls_socket.recv(n - len(data))
        except (ssl.SSLError, OSError) as e:
            raise SecureChannelError(f"receive failed: {e}")
        if not chunk:
            raise SecureChannelError("connection closed")
        data += chunk
    return data


def send_msg(tls_socket, data):
    # 4 byte length then the data, tcp doesnt keep message boundaries
    if len(data) > MAX_MSG_SIZE:
        raise SecureChannelError("message too big")
    try:
        tls_socket.sendall(struct.pack("!I", len(data)) + data)
    except (ssl.SSLError, OSError) as e:
        raise SecureChannelError(f"send failed: {e}")


def recv_msg(tls_socket):
    (length,) = struct.unpack("!I", _recv_exact(tls_socket, 4))
    if length > MAX_MSG_SIZE:
        raise SecureChannelError("message too big")
    return _recv_exact(tls_socket, length)
