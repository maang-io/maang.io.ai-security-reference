"""TLS on localhost: a throwaway certificate authority, a server, and clients that do and
do not trust it. Then pinning, then mutual TLS.

    uv run python -m cryptolab.tlsdemo

Every key and certificate is created when the script starts and is gone when it ends.
The servers listen on 127.0.0.1 only, on ports the operating system picks.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import socket
import ssl
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "127.0.0.1"
TIMEOUT = 5


@dataclass
class Identity:
    """A certificate and the private key that goes with it."""

    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def cert_pem(self) -> str:
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _builder(subject: str, issuer: x509.Name, public_key) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))  # throwaway: one hour
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def _key_usage(*, signs_certificates: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not signs_certificates,
        key_cert_sign=signs_certificates,
        crl_sign=signs_certificates,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )


def make_ca(common_name: str) -> Identity:
    """A self-signed certificate that is allowed to sign other certificates."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        _builder(common_name, _name(common_name), key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(signs_certificates=True), critical=True)
        .sign(key, hashes.SHA256())
    )
    return Identity(cert, key)


def make_leaf(ca: Identity, common_name: str, *, server: bool) -> Identity:
    """A certificate signed by `ca`. A server's names go in the subject alternative name."""
    key = ec.generate_private_key(ec.SECP256R1())
    usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        _builder(common_name, ca.cert.subject, key.public_key())
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(signs_certificates=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()),
            critical=False,
        )
    )
    if server:
        names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(HOST))]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return Identity(builder.sign(ca.key, hashes.SHA256()), key)


def public_key_pin(cert: x509.Certificate) -> str:
    """SHA-256 of the certificate's public key (its SubjectPublicKeyInfo), as hex."""
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def _load_identity(context: ssl.SSLContext, identity: Identity) -> None:
    """`ssl` reads a certificate and key from files, so write them to a temporary folder."""
    with tempfile.TemporaryDirectory() as folder:
        cert_file, key_file = Path(folder) / "cert.pem", Path(folder) / "key.pem"
        cert_file.write_text(identity.cert_pem)
        key_file.touch(mode=0o600)
        key_file.write_bytes(identity.key_pem)
        context.load_cert_chain(cert_file, key_file)


def server_context(identity: Identity, client_ca: Identity | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    _load_identity(context, identity)
    if client_ca is not None:  # mutual TLS: the server asks for a certificate too
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cadata=client_ca.cert_pem)
    return context


def client_context(trust: Identity | None, identity: Identity | None = None) -> ssl.SSLContext:
    """`trust=None` means the operating system's trust store, as any ordinary client uses."""
    # The default context checks the certificate chain and the host name.
    context = ssl.create_default_context(cadata=trust.cert_pem if trust else None)
    if identity is not None:
        _load_identity(context, identity)
    return context


class Server:
    """Answers each TLS connection with one line that says who the server thinks called."""

    def __init__(self, context: ssl.SSLContext):
        self._context = context
        self._socket = socket.create_server((HOST, 0))
        self.port = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                raw, _ = self._socket.accept()
            except OSError:
                return  # closed
            raw.settimeout(TIMEOUT)
            try:
                with self._context.wrap_socket(raw, server_side=True) as tls:
                    tls.recv(1024)
                    peer = tls.getpeercert()
                    caller = _common_name(peer) if peer else "a caller with no certificate"
                    tls.sendall(f"hello, {caller}\n".encode())
            except (ssl.SSLError, OSError):
                raw.close()  # the handshake failed; the client sees why

    def close(self) -> None:
        self._socket.close()
        self._thread.join(timeout=TIMEOUT)


def _common_name(peer: dict) -> str:
    return next(value for rdn in peer["subject"] for key, value in rdn if key == "commonName")


@dataclass
class Result:
    ok: bool
    detail: str  # the server's reply, or the reason the connection failed
    tls_version: str = ""
    cipher: str = ""
    server_name: str = ""
    issuer: str = ""
    pin: str = ""


def connect(port: int, context: ssl.SSLContext, server_hostname: str = HOST) -> Result:
    """Open one TLS connection, send one line, read the reply."""
    try:
        with (
            socket.create_connection((HOST, port), timeout=TIMEOUT) as raw,
            context.wrap_socket(raw, server_hostname=server_hostname) as tls,
        ):
            peer = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
            tls.sendall(b"hello\n")
            reply = tls.recv(1024).decode().strip()
            if not reply:
                return Result(False, "the server closed the connection")
            return Result(
                True,
                reply,
                tls_version=tls.version() or "",
                cipher=tls.cipher()[0],
                server_name=_common_name(peer),
                issuer=next(v for rdn in peer["issuer"] for k, v in rdn if k == "commonName"),
                pin=public_key_pin(x509.load_der_x509_certificate(der)),
            )
    except ssl.SSLCertVerificationError as err:
        return Result(False, f"certificate verify failed: {err.verify_message}")
    except ssl.SSLError as err:
        return Result(False, f"TLS alert from the server: {(err.reason or str(err)).lower()}")
    except OSError as err:
        return Result(False, f"connection closed by the server ({type(err).__name__})")


def connect_pinned(port: int, context: ssl.SSLContext, pin: str) -> Result:
    """Chain and name are checked as usual; then the server's public key must match the pin."""
    result = connect(port, context)
    if result.ok and result.pin != pin:
        return Result(
            False, "pin mismatch: the chain is valid but the public key is not the pinned one"
        )
    return result


def _show(label: str, result: Result) -> None:
    print(f"  {label}")
    print(f"    {'OK    ' if result.ok else 'FAILED'} {result.detail}")
    if result.ok:
        print(f"           {result.tls_version}, {result.cipher}")
        print(f"           server certificate: {result.server_name}, issued by {result.issuer}")


def main() -> int:
    ca = make_ca("Lab Root CA")
    other_ca = make_ca("Some Other CA")
    server_id = make_leaf(ca, "lab-server", server=True)
    client_id = make_leaf(ca, "billing-service", server=False)
    stranger_id = make_leaf(other_ca, "billing-service", server=False)

    print("1. TLS: the server proves who it is")
    server = Server(server_context(server_id))
    _show("client that trusts Lab Root CA", connect(server.port, client_context(ca)))
    _show(
        "client with the operating system's trust store", connect(server.port, client_context(None))
    )
    _show(
        "client that trusts Lab Root CA, but expects the name payments.internal",
        connect(server.port, client_context(ca), server_hostname="payments.internal"),
    )
    print()

    print("2. Pinning: the client also remembers the server's public key")
    pin = public_key_pin(server_id.cert)
    print(f"  pin (SHA-256 of the public key): {pin[:32]}...")
    _show("pinned client, same server key", connect_pinned(server.port, client_context(ca), pin))
    server.close()
    renewed = Server(server_context(make_leaf(ca, "lab-server", server=True)))
    _show(
        "pinned client, after the server renews with a new key from the same CA",
        connect_pinned(renewed.port, client_context(ca), pin),
    )
    _show("client without a pin, same renewed server", connect(renewed.port, client_context(ca)))
    renewed.close()
    print()

    print("3. Mutual TLS: the client proves who it is too")
    mutual = Server(server_context(server_id, client_ca=ca))
    _show("client with no certificate", connect(mutual.port, client_context(ca)))
    _show(
        "client with a certificate from Lab Root CA",
        connect(mutual.port, client_context(ca, client_id)),
    )
    _show(
        "client with a certificate from Some Other CA (same name in it)",
        connect(mutual.port, client_context(ca, stranger_id)),
    )
    mutual.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
