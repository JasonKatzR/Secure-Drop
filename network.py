
import socket
from crypto_utils import encrypt, decrypt

PORT = 5001

def check_online(contacts, my_name, key):
    online_contacts = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0) 
    sock.bind(('', PORT))

   
    for person in contacts:
        msg = f"PING|{my_name}"
        enc_msg = encrypt(msg.encode("utf-8"), key)
        try:
            sock.sendto(enc_msg, (person["ip"], PORT))
        except:
            pass

    
    try:
        while True:
            data, addr = sock.recvfrom(1024)
            try:
                decrypted = decrypt(data, key).decode("utf-8")
                if decrypted.startswith("PONG|"):
                    name = decrypted.split("|")[1]
                    if name not in online_contacts:
                        online_contacts.append(name)
            except:
                pass
    except socket.timeout:
        pass

    sock.close()
    return online_contacts
