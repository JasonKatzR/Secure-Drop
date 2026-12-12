all files must be present and in the same directory for the program to work

to run the program use python3 main.py or ./secure_drop

must have pycryptodome package

python3 -m pip install --break-system-packages pycryptodome cryptography pyyaml

# 1. Generate the 4096-bit RSA CA private key
openssl genrsa -out ca.key 4096

# 2. Generate the self-signed root CA certificate (valid for 10 years)
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -subj "/CN=SecureDrop Root CA" \
  -out ca.crt

# 3. Restrict permissions on the CA private key
chmod 600 ca.key