"""
Reproduce the pyOpenSSL CA trust chain across three observable stages:

  1. configuration read   -- Context.load_verify_locations
  2. certificate store    -- Context.get_cert_store() + X509_STORE_get0_objects
  3. in-memory handshake  -- verify callback + verified chain

Certificates are generated at runtime, valid for a few minutes only, and
written to a temporary directory.  Nothing here needs a listening socket:
the handshake runs over memory BIOs (Connection(ctx, None)).

The shared report carries only stage names and public verification codes.
Full OpenSSL error queues and exception text go to a local log.

Usage:
    .venv/bin/python diagnostics/ca_trust_chain.py --artifacts DIR
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import subprocess
import tempfile
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from OpenSSL import SSL, __version__ as pyopenssl_version, crypto

_lib = SSL._lib


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _new_cert(
    subject: x509.Name,
    issuer: x509.Name,
    public_key,
    signer,
    *,
    ca: bool,
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(minutes=10))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
        .sign(signer, hashes.SHA256())
    )


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _fingerprint(cert: x509.Certificate) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def _subject_hash(cert: x509.Certificate) -> str:
    legacy = crypto.load_certificate(crypto.FILETYPE_PEM, _pem_cert(cert))
    return f"{legacy.get_subject().hash():08x}"


def _legacy_subject_hash(cert_file: str) -> str | None:
    """Ask the OpenSSL CLI for the pre-1.0 hash name, when available."""
    try:
        result = subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                cert_file,
                "-noout",
                "-subject_hash_old",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and value else None


def _public_code_name(value: int) -> str:
    code = SSL.X509VerificationCodes
    if value == code.OK:
        return "X509_V_OK"
    return next(
        (
            name
            for name, attr in vars(code).items()
            if isinstance(attr, int) and attr == value
        ),
        f"X509_V_ERR_UNMAPPED_{value}",
    )


def _store_count(context: SSL.Context) -> int | None:
    store = context.get_cert_store()
    if store is None:
        return None
    objects = _lib.X509_STORE_get0_objects(store._store)
    return int(_lib.sk_X509_OBJECT_num(objects))


def _drain_error_queue() -> list[tuple[str, str, str]]:
    errors = []
    while True:
        error = _lib.ERR_get_error()
        if error == 0:
            return errors
        errors.append(
            (
                _lib.ERR_lib_error_string(error),
                _lib.ERR_func_error_string(error),
                _lib.ERR_reason_error_string(error),
            )
        )


def _handshake_memory(
    context: SSL.Context, server_cert_file: str, server_key_file: str
) -> dict:
    """Run a full handshake over memory BIOs and collect trust evidence."""
    events: list[dict] = []

    def verify(conn, cert, error_number, depth, preverify_ok):
        events.append(
            {
                "depth": int(depth),
                "code": int(error_number),
                "public_code": _public_code_name(int(error_number)),
                "preverify_ok": bool(preverify_ok),
                "cert_cn": cert.get_subject().CN,
                "cert_serial": str(cert.get_serial_number()),
                "cert_sha256": _fingerprint(cert.to_cryptography()),
            }
        )
        return bool(preverify_ok)

    context.set_verify(SSL.VERIFY_PEER, verify)
    client = SSL.Connection(context, None)
    client.set_connect_state()
    client.set_tlsext_host_name(b"srv.local")

    server_context = SSL.Context(SSL.TLS_SERVER_METHOD)
    server_context.use_certificate_file(server_cert_file, SSL.FILETYPE_PEM)
    server_context.use_privatekey_file(server_key_file, SSL.FILETYPE_PEM)
    server = SSL.Connection(server_context, None)
    server.set_accept_state()

    finished: dict[str, bool] = {}
    terminal: dict[str, str] = {}
    for _ in range(2000):
        for source, sink in ((client, server), (server, client)):
            while True:
                try:
                    chunk = source.bio_read(65536)
                except SSL.WantReadError:
                    break
                if not chunk:
                    break
                sink.bio_write(chunk)
        for name, conn in (("client", client), ("server", server)):
            if finished.get(name):
                continue
            try:
                conn.do_handshake()
            except SSL.WantReadError:
                continue
            except Exception as exc:  # noqa: BLE001 - diagnosis captures all
                terminal[name] = repr(exc)
                finished[name] = True
            else:
                finished[name] = True
        if len(finished) == 2:
            break

    try:
        chain = client.get_verified_chain()
    except Exception:  # noqa: BLE001
        chain = None
    verified_chain = None
    if chain:
        verified_chain = [
            {
                "cn": cert.get_subject().CN,
                "serial": str(cert.get_serial_number()),
                "sha256": _fingerprint(cert.to_cryptography()),
            }
            for cert in chain
        ]
    return {
        "ok": not terminal,
        "terminal_messages": terminal,
        "events": events,
        "verified_chain": verified_chain,
        "store_after": _store_count(context),
    }


def _make_material(root: str) -> dict:
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "ShortLived Root")]
    )
    ca_key = _new_key()
    ca_cert = _new_cert(name, name, ca_key.public_key(), ca_key, ca=True)

    rogue_key = _new_key()
    rogue_cert = _new_cert(
        name, name, rogue_key.public_key(), rogue_key, ca=True
    )

    server_key = _new_key()
    server_cert = _new_cert(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "srv.local")]),
        name,
        server_key.public_key(),
        ca_key,
        ca=False,
    )

    paths = {
        "ca_file": os.path.join(root, "ca.pem"),
        "rogue_file": os.path.join(root, "rogue.pem"),
        "server_cert_file": os.path.join(root, "server.pem"),
        "server_key_file": os.path.join(root, "server.key"),
    }
    for label, cert in (
        ("ca_file", ca_cert),
        ("rogue_file", rogue_cert),
        ("server_cert_file", server_cert),
    ):
        with open(paths[label], "wb") as handle:
            handle.write(_pem_cert(cert))
    with open(paths["server_key_file"], "wb") as handle:
        handle.write(_pem_key(server_key))

    return {
        "ca": ca_cert,
        "rogue": rogue_cert,
        "server": server_cert,
        **paths,
    }


def _dir(root: str, name: str) -> str:
    path = os.path.join(root, name)
    os.makedirs(path, exist_ok=True)
    return path


def _scenarios(
    root: str, material: dict
) -> list[tuple[str, str | None, str | None, str]]:
    modern = _subject_hash(material["ca"])
    legacy = _legacy_subject_hash(material["ca_file"])

    hashed = _dir(root, "capath_hashed")
    with open(os.path.join(hashed, modern + ".0"), "wb") as handle:
        handle.write(_pem_cert(material["ca"]))

    flat = _dir(root, "capath_flat")
    with open(os.path.join(flat, "ca.pem"), "wb") as handle:
        handle.write(_pem_cert(material["ca"]))

    wrong = _dir(root, "capath_wrong_cert")
    with open(os.path.join(wrong, modern + ".0"), "wb") as handle:
        handle.write(_pem_cert(material["rogue"]))

    empty = _dir(root, "capath_empty")
    missing = os.path.join(root, "capath_missing")

    scenarios = [
        {
            "name": "cafile_control",
            "cafile": material["ca_file"],
            "capath": None,
            "note": "explicit file entry",
            "action": "load",
        },
        {
            "name": "capath_hashed_control",
            "cafile": None,
            "capath": hashed,
            "note": "rehashed directory entry",
            "action": "load",
        },
        {
            "name": "capath_flat_unhashed",
            "cafile": None,
            "capath": flat,
            "note": "PEM present but no hash link",
            "action": "load",
        },
        {
            "name": "capath_empty",
            "cafile": None,
            "capath": empty,
            "note": "directory exists, no certs",
            "action": "load",
        },
        {
            "name": "capath_missing",
            "cafile": None,
            "capath": missing,
            "note": "path does not exist",
            "action": "load",
        },
        {
            "name": "capath_hash_name_wrong_cert",
            "cafile": None,
            "capath": wrong,
            "note": "hash name, wrong issuer",
            "action": "load",
        },
        {
            "name": "capath_is_regular_file",
            "cafile": None,
            "capath": material["ca_file"],
            "note": "capath points at a file",
            "action": "load",
        },
        {
            "name": "cafile_is_directory",
            "cafile": hashed,
            "capath": None,
            "note": "cafile points at a directory",
            "action": "load",
        },
        {
            "name": "store_add_cert_control",
            "cafile": None,
            "capath": None,
            "note": "get_cert_store().add_cert, no path",
            "action": "store_add_cert",
        },
        {
            "name": "detached_store_directory",
            "cafile": None,
            "capath": hashed,
            "note": "standalone X509Store, not attached",
            "action": "detached_store",
        },
    ]
    if legacy and legacy != modern:
        old_hash = _dir(root, "capath_old_hash")
        with open(os.path.join(old_hash, legacy + ".0"), "wb") as handle:
            handle.write(_pem_cert(material["ca"]))
        scenarios.insert(
            5,
            {
                "name": "capath_legacy_hash_only",
                "cafile": None,
                "capath": old_hash,
                "note": "rehashed with legacy hash algorithm",
                "action": "load",
            },
        )
    return scenarios


def run(artifacts: str) -> dict:
    temp_root = tempfile.mkdtemp(prefix="pyopenssl-ca-")
    material = _make_material(temp_root)

    results = []
    local_only: list[str] = []
    for scenario in _scenarios(temp_root, material):
        name = scenario["name"]
        cafile = scenario["cafile"]
        capath = scenario["capath"]
        action = scenario["action"]
        context = SSL.Context(SSL.TLS_CLIENT_METHOD)
        load = {
            "ok": True,
            "exception": None,
            "store_after_load": None,
            "entry": "load_verify_locations",
        }
        try:
            if action == "store_add_cert":
                load["entry"] = "get_cert_store().add_cert"
                context.get_cert_store().add_cert(
                    crypto.X509.from_cryptography(material["ca"])
                )
            elif action == "detached_store":
                load["entry"] = "detached X509Store.load_locations"
                detached = crypto.X509Store()
                detached.load_locations(cafile, capath)
                objects = _lib.X509_STORE_get0_objects(detached._store)
                load["store_after_load"] = int(
                    _lib.sk_X509_OBJECT_num(objects)
                )
            else:
                context.load_verify_locations(cafile, capath)
        except Exception as exc:  # noqa: BLE001
            load["ok"] = False
            load["exception"] = repr(exc)
            local_only.append(f"[{name}] stage 1 load exception: {exc!r}")
        else:
            if load["store_after_load"] is None:
                load["store_after_load"] = _store_count(context)
        errors = _drain_error_queue()
        if errors:
            local_only.append(f"[{name}] stage 1 OpenSSL queue: {errors!r}")

        handshake = None
        if load["ok"]:
            try:
                handshake = _handshake_memory(
                    context,
                    material["server_cert_file"],
                    material["server_key_file"],
                )
            except Exception as exc:  # noqa: BLE001
                handshake = {
                    "ok": False,
                    "terminal_messages": {"setup": repr(exc)},
                    "events": [],
                    "verified_chain": None,
                    "store_after": None,
                }
                local_only.append(
                    f"[{name}] stage 3 setup exception: {exc!r}"
                )
            for role, message in handshake["terminal_messages"].items():
                local_only.append(
                    f"[{name}] stage 3 {role} terminal: {message}"
                )

        results.append(
            {
                "name": name,
                "note": scenario["note"],
                "cafile": cafile,
                "capath": capath,
                "load": load,
                "handshake": handshake,
            }
        )

    os.makedirs(artifacts, exist_ok=True)
    local_log = os.path.join(artifacts, "local-openssl-errors.log")
    with open(local_log, "w") as handle:
        handle.write("\n".join(local_only) + "\n")

    return {"material": material, "results": results, "temp_root": temp_root}


def shared_report(data: dict) -> str:
    openssl = SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode()
    lines = [
        "# CA trust chain: stage-by-stage evidence",
        "",
        f"- pyOpenSSL: `{pyopenssl_version}`",
        f"- library OpenSSL: `{openssl}`",
        "- certificates: generated per run, valid for ten minutes",
        "",
        "| scenario | intent | stage 1 load | stage 2 store after load | "
        "stage 3 handshake | public verify code | store after handshake |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in data["results"]:
        load = item["load"]
        if load["ok"]:
            stage1 = f"ok ({load['entry']})"
        else:
            kind = load["exception"].split("(", 1)[0]
            stage1 = f"error ({kind})"
        stage2 = (
            "-"
            if load["store_after_load"] is None
            else str(load["store_after_load"])
        )
        handshake = item["handshake"]
        if handshake is None:
            stage3, code, post = "not attempted", "-", "-"
        else:
            stage3 = "pass" if handshake["ok"] else "trust failure"
            failing = [e for e in handshake["events"] if not e["preverify_ok"]]
            code = failing[0]["public_code"] if failing else "X509_V_OK"
            post = (
                "-"
                if handshake["store_after"] is None
                else str(handshake["store_after"])
            )
        lines.append(
            f"| `{item['name']}` | {item['note']} | {stage1} | {stage2} | "
            f"{stage3} | `{code}` | {post} |"
        )

    lines += [
        "",
        "## Certificates actually selected during verification",
        "",
        "| scenario | depth | CN | serial | sha256 |",
        "|---|---|---|---|---|",
    ]
    for item in data["results"]:
        handshake = item["handshake"]
        if not handshake:
            continue
        seen = {(e["depth"], e["cert_serial"]) for e in handshake["events"]}
        for event in handshake["events"]:
            key = (event["depth"], event["cert_serial"])
            if key in seen:
                seen.discard(key)
                lines.append(
                    f"| `{item['name']}` | {event['depth']} | "
                    f"{event['cert_cn']} | {event['cert_serial']} | "
                    f"`{event['cert_sha256']}` |"
                )

    lines += ["", "## Generated material", ""]
    for label in ("ca", "rogue", "server"):
        cert = data["material"][label]
        lines.append(
            f"- `{label}`: CN={cert.subject.rfc4514_string()}, "
            f"serial={cert.serial_number}, sha256=`{_fingerprint(cert)}`"
        )

    lines += [
        "",
        "## Reading the stages",
        "",
        "- Stage 1 success only means libssl accepted the path arguments. "
        "For a directory it does not mean any certificate was read.",
        "- Stage 2 is populated immediately for `cafile`, but stays at 0 for "
        "`capath` until a handshake performs a hash-name lookup.",
        "- Stage 3 is the only proof of trust: the depth-1 callback must "
        "present the expected issuer certificate.",
        "- Full OpenSSL error queues and exception text are kept locally in "
        "`local-openssl-errors.log`; this shared report carries only stage "
        "names and public verification codes.",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", default="diagnostics/artifacts")
    args = parser.parse_args()
    data = run(args.artifacts)
    report = shared_report(data)
    with open(os.path.join(args.artifacts, "shared-report.md"), "w") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
