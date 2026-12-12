# certUtils.py
import datetime
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CERT_VALIDITY_DAYS = 365
DEFAULT_CA_CERT = "ca.crt"
DEFAULT_CA_KEY = "ca.key"


def certPaths(email, certDir="."):
    return (
        os.path.join(certDir, f"{email}.crt"),
        os.path.join(certDir, f"{email}.key"),
        os.path.join(certDir, DEFAULT_CA_CERT),
    )


def checkOwnCert(email, certFile):
    with open(certFile, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return len(names) == 1 and names[0].value == email


def isIssuedByCa(certFile, caCertPath=DEFAULT_CA_CERT):
    if not (os.path.exists(certFile) and os.path.exists(caCertPath)):
        return False

    try:
        with open(certFile, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        with open(caCertPath, "rb") as f:
            caCert = x509.load_pem_x509_certificate(f.read())

        cert.verify_directly_issued_by(caCert)
        return True
    except Exception:
        return False


def keyMatchesCert(keyFile, certFile):
    if not (os.path.exists(keyFile) and os.path.exists(certFile)):
        return False

    try:
        with open(keyFile, "rb") as f:
            privateKey = serialization.load_pem_private_key(f.read(), password=None)
        with open(certFile, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        return privateKey.public_key() == cert.public_key()
    except Exception:
        return False


def isCertValid(email, certFile, caCertPath=DEFAULT_CA_CERT):
    if not isIssuedByCa(certFile, caCertPath):
        return False

    try:
        with open(certFile, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        now = datetime.datetime.now(datetime.timezone.utc)
        if now < cert.not_valid_before_utc or now >= cert.not_valid_after_utc:
            return False

        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return len(names) == 1 and names[0].value == email
    except Exception:
        return False


def getPeerEmail(sslSock):
    derCert = sslSock.getpeercert(binary_form=True)
    if not derCert:
        return None

    cert = x509.load_der_x509_certificate(derCert)
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) != 1:
        return None
    return names[0].value.strip().lower()


def issueClientCert(email, certDir=".", caCertPath=DEFAULT_CA_CERT, caKeyPath=DEFAULT_CA_KEY):
    certPath, keyPath, _ = certPaths(email, certDir)

    if keyMatchesCert(keyPath, certPath) and isCertValid(email, certPath, caCertPath):
        return True

    if not (os.path.exists(caCertPath) and os.path.exists(caKeyPath)):
        return False

    with open(caCertPath, "rb") as f:
        caCert = x509.load_pem_x509_certificate(f.read())
    with open(caKeyPath, "rb") as f:
        caKey = serialization.load_pem_private_key(f.read(), password=None)

    clientKey = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, email),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    clientCert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(caCert.subject)
        .public_key(clientKey.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=CERT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH,
                ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=False,
        )
        .sign(caKey, hashes.SHA256())
    )

    with open(keyPath, "wb") as f:
        f.write(clientKey.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    os.chmod(keyPath, 0o600)

    with open(certPath, "wb") as f:
        f.write(clientCert.public_bytes(serialization.Encoding.PEM))

    return True