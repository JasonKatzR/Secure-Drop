from Crypto.Cipher import AES

def encrypt(data, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return (cipher.nonce + tag + ciphertext)

def decrypt(data, key):
    GCMnonce = data[:16]
    GCMtag = data[16:32]
    ciphertext = data[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=GCMnonce)
    return cipher.decrypt_and_verify(ciphertext, GCMtag)