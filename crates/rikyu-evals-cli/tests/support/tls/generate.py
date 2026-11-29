#!/usr/bin/env python3
# WHY: author offline TLS fixtures for AC-01.5, independently of any external server.
# Regeneration requires Python cryptography; it is not a product or Cargo dependency.
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).parent

def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])

def certificate(label, subject_key, issuer, issuer_key, ca=False, expired=False, wrong=False):
    builder = (x509.CertificateBuilder().subject_name(name(label)).issuer_name(issuer)
               .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(datetime(2000, 1, 1, tzinfo=timezone.utc))
               .not_valid_after(datetime(2001 if expired else 2100, 1, 1, tzinfo=timezone.utc))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName('wrong.invalid')] if wrong else
            [x509.DNSName('localhost'), x509.IPAddress(ip_address('127.0.0.1'))]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())

def write(label, cert, private_key=None):
    (HERE / (label + '.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if private_key:
        (HERE / (label + '.key.pem')).write_bytes(private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))

ca_key = key()
ca = certificate('Rikyu synthetic test CA', ca_key, name('Rikyu synthetic test CA'), ca_key, ca=True)
write('ca', ca)
for label in ['valid', 'expired', 'wrong-host', 'self-signed']:
    leaf_key = key()
    self_signed = label == 'self-signed'
    cert = certificate(label, leaf_key, name(label) if self_signed else ca.subject,
                       leaf_key if self_signed else ca_key, expired=label == 'expired',
                       wrong=label == 'wrong-host')
    write(label, cert, leaf_key)
