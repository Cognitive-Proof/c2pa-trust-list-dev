"""Run the local authorize → verify → withdraw → verify milestone."""
import datetime as dt
import json
import ssl
import threading
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from registry.service import Registry, handler
from registry.verifier import Verifier
from trustlist import jades

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "registry"


def certificate(common_name):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(min(now, START) - dt.timedelta(days=1))
            .not_valid_after(max(now, START) + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .sign(key, hashes.SHA384()))
    return key, cert


START = dt.datetime(2026, 12, 11, 12, tzinfo=dt.timezone.utc)


def test_registry_milestone(tmp_path):
    now = START
    key, cert = certificate("localhost")
    certfile = tmp_path / "localhost.pem"
    keyfile = tmp_path / "localhost.key"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certfile, keyfile)
    client_tls = ssl.create_default_context(cafile=str(certfile))
    directory = {"type": "cawg.testnet.directory", "sequence": 1, "NextUpdate": (now + dt.timedelta(days=1)).isoformat(),
                 "ttl": 300, "timeout": 5, "affiliations": {}, "authorities": {}}
    registries = {}
    with ExitStack() as stack:
        for sector in ("film", "music"):
            authority = f"did:example:{sector}"
            resource = f"{sector}.affiliation"
            owners = {f"{sector}-reviewer": Ed25519PublicKey.from_public_bytes(
                (FIXTURES / f"{sector}-reviewer.pub").read_bytes())}
            registry = Registry(authority, owners, {("issue", resource)}, lambda: now)
            registries[sector] = registry
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler(registry))
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            directory["affiliations"][f"https://{sector}.example"] = {"authority_id": authority, "resource": resource}
            directory["authorities"][authority] = {"issue": [resource], "endpoint": f"https://localhost:{server.server_port}/authorization"}

        a = registries["film"].activate(FIXTURES / "film-A.json", bootstrap=True)
        registries["music"].activate(FIXTURES / "music.json", bootstrap=True)
        signing_key, pin = certificate("directory.test")
        signed = jades.sign(json.dumps(directory).encode(), pin, jades.LocalSigner(signing_key), now)

        def status(url):
            assert url == "https://status.test/list"
            return (FIXTURES / "status.jwt").read_text()

        verifier = Verifier(signed, pin, FIXTURES / "manifest-settings.json", client_tls, status)
        film = FIXTURES / "film.jpg"
        before = verifier.verify(film, now)
        music = verifier.verify(FIXTURES / "music.jpg", now)
        assert music["entries"][0]["entity_id"] == before["entries"][0]["entity_id"]
        assert music["verdict"] == "denied" and music["entries"][0]["resource"] == "music.affiliation"
        now += dt.timedelta(seconds=1)
        b = registries["film"].activate(FIXTURES / "film-B.json")
        now = START + dt.timedelta(seconds=299)
        warm = verifier.verify(film, now)
        now += dt.timedelta(seconds=1)
        after = verifier.verify(film, now)
        for result, verdict, cache, revision in [(before, "authorized", "miss", a), (warm, "authorized", "hit", a),
                                                  (after, "denied", "miss", b)]:
            print(json.dumps(result, sort_keys=True))
            assert result["verdict"] == verdict
            assert result["entries"][0]["cache"] == cache and result["entries"][0]["revision"] == revision
            assert (result["signature"], result["binding"], result["status"]) == ("valid", "valid", "clear")
            assert all(result[k] == before[k] for k in ("asset_sha256", "directory_sha256", "sequence"))
        assert before["ica_code"] == "cawg.ica.credential_valid"
        assert after["ica_code"] == "cawg.ica.untrusted_issuer"
        assert after["entries"][0]["code"] == "testnet.authorization.denied"
