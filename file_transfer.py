# file_transfer.py
# milestone 5, main.py and network.py already call these two functions
import os
import struct
from network import send_json, recv_json
from Crypto.Hash import SHA256
import secure_channel as sc

CHUNK_SIZE = 64 * 1024
SEQ_HEADER_SIZE = 8
SEQ_MODULUS = 2 ** 64
MAX_SEQ = 2 ** 64 - 1


def safeDestPath(rawFilename):
    cleanName = os.path.basename(rawFilename or "").strip()
    if not cleanName or cleanName in (".", ".."):
        return None
    return os.path.join(".", cleanName)


def computeSha256(path):
    hasher = SHA256.new()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def send_file(tls_socket, peer_email, path):
    # tls_socket already mutually authenticated to peer_email
    if not os.path.isfile(path):
        print("  File not found.")
        return False

    filename = os.path.basename(path)
    fileSize = os.path.getsize(path)
    fileHash = computeSha256(path)
    seq = int.from_bytes(os.urandom(SEQ_HEADER_SIZE), "big")

    # first message has to be type file_request so receiver routes it to receive_file
    send_json(tls_socket, {
        "type": "file_request",
        "filename": filename,
        "size": fileSize,
        "sha256": fileHash,
        "seq": seq,
    })

    reply = recv_json(tls_socket)
    if reply.get("type") != "file_accept":
        print("  Contact has declined the transfer request.")
        return False
    print("  Contact has accepted the transfer request.")

    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            frame = struct.pack("!Q", seq) + chunk
            sc.send_msg(tls_socket, frame)
            seq = (seq + 1) % SEQ_MODULUS

    ack = recv_json(tls_socket)
    if ack.get("type") != "file_done":
        reason = ack.get("reason", "unknown error")
        print(f"  Transfer failed on receiver: {reason}")
        return False

    print("  File has been successfully transferred.")
    return True


def receive_file(tls_socket, contact, request, ask):
    destPath = safeDestPath(request.get("filename"))
    expectedSize = request.get("size")
    expectedHash = request.get("sha256")
    expectedSeq = request.get("seq")

    validSeq = isinstance(expectedSeq, int) and not isinstance(expectedSeq, bool) and 0 <= expectedSeq <= MAX_SEQ
    if destPath is None or not isinstance(expectedSize, int) or expectedSize < 0 or not expectedHash or not validSeq:
        send_json(tls_socket, {"type": "file_decline"})
        return False

    question = f"Contact '{contact['name']} <{contact['email']}>' is sending a file. Accept (y/n)?"
    if not ask(question):
        send_json(tls_socket, {"type": "file_decline"})
        return False

    send_json(tls_socket, {"type": "file_accept"})

    tmpPath = f"{destPath}.part"
    hasher = SHA256.new()
    bytesReceived = 0

    try:
        with open(tmpPath, "wb") as f:
            while bytesReceived < expectedSize:
                frame = sc.recv_msg(tls_socket)
                if len(frame) <= SEQ_HEADER_SIZE:
                    raise sc.SecureChannelError("received malformed or empty chunk frame")

                (frameSeq,) = struct.unpack("!Q", frame[:SEQ_HEADER_SIZE])
                if frameSeq != expectedSeq:
                    raise sc.SecureChannelError(f"replay or out-of-order chunk: expected seq {expectedSeq}, got {frameSeq}")

                chunk = frame[SEQ_HEADER_SIZE:]
                bytesReceived += len(chunk)
                if bytesReceived > expectedSize:
                    raise sc.SecureChannelError("sender exceeded advertised file size")

                f.write(chunk)
                hasher.update(chunk)
                expectedSeq = (expectedSeq + 1) % SEQ_MODULUS

        if hasher.hexdigest() != expectedHash:
            raise sc.SecureChannelError("SHA-256 integrity verification failed")

        os.replace(tmpPath, destPath)
        send_json(tls_socket, {"type": "file_done"})
        print(f"\n  File '{os.path.basename(destPath)}' received from {contact['email']}.")
        return True

    except Exception as e:
        if os.path.exists(tmpPath):
            os.remove(tmpPath)
        try:
            send_json(tls_socket, {"type": "file_error", "reason": str(e)})
        except Exception:
            pass
        print(f"\n  File transfer aborted: {e}")
        return False