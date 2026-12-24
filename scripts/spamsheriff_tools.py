#!/usr/bin/env python3
"""Local maintenance and optional sign-in tools for SpamSheriff. See docs/maintenance.md."""
from __future__ import annotations

import argparse
import contextlib
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

MAGIC = b"SpamSheriff-backup\x01"
CHUNK = 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}")
MEMBER = re.compile(
    r"state\.db|vault\.key|ui-theme|blobs/blobs/[0-9a-f]{2}/[0-9a-f]{64}\.zblob|"
    r"routing/(?:publisher\.pub|active|previous|[0-9a-f]{64}\.(?:json|sig))"
)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def local_file(base, name):
    check(MEMBER.fullmatch(name), "Unexpected backup member")
    path = base
    for piece in name.split("/"):
        path /= piece
        check(not path.is_symlink(), "Symbolic links are not supported")
    check(path.resolve().is_relative_to(base.resolve()), "Path outside data directory")
    return path


@contextlib.contextmanager
def exclusive(base):
    """Match NativeFileLock on dispatch.lock. The application must be closed."""
    check(local_file(base, "state.db").is_file(), "Select a SpamSheriff state directory")
    path = base / "dispatch.lock"
    check(not path.is_symlink(), "Invalid lock file")
    with path.open("a+b") as stream:
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def derive(password, salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode("utf-8"))


def integrity(path):
    with contextlib.closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db:
        check(db.execute("PRAGMA integrity_check").fetchone() == ("ok",), "Invalid state database")
        db.execute("SELECT id,blob_sha256 FROM messages LIMIT 1")


def backup(base, destination, password):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    base = base.resolve()
    check(password, "Use a nonempty passphrase")
    check(not destination.resolve().is_relative_to(base), "Choose a location outside app data")
    check(not destination.exists(), "Backup already exists")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC+salt+nonce
    enc = Cipher(algorithms.AES(derive(password, salt)), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(header)
    with exclusive(base), tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = Path(temp)
        snapshot = root / "state.db"
        with contextlib.closing(sqlite3.connect(base.as_uri()+"/state.db?mode=ro", uri=True)) as db, \
                contextlib.closing(sqlite3.connect(snapshot)) as copy:
            db.backup(copy)
        integrity(snapshot)
        with zipfile.ZipFile(root / "snapshot", "w", allowZip64=True) as archive:
            archive.write(snapshot, "state.db")
            check(local_file(base, "vault.key").is_file(), "Missing vault key")
            with contextlib.closing(sqlite3.connect(snapshot)) as db:
                for (sha,) in db.execute("SELECT blob_sha256 FROM messages WHERE blob_sha256!=''"):
                    check(SHA.fullmatch(sha), "Invalid blob key")
                    check(local_file(base, f"blobs/blobs/{sha[:2]}/{sha}.zblob").is_file(), "Missing message original")
            for pattern in ("ui-theme", "vault.key", "blobs/blobs/*/*.zblob", "routing/*"):
                for path in base.glob(pattern):
                    name = path.relative_to(base).as_posix()
                    if MEMBER.fullmatch(name) and local_file(base, name).is_file():
                        archive.write(path, name)
        sealed = root / "encrypted"
        with (root / "snapshot").open("rb") as inp, sealed.open("xb") as out:
            out.write(header)
            while chunk := inp.read(CHUNK):
                out.write(enc.update(chunk))
            out.write(enc.finalize())
            out.write(enc.tag)
            out.flush()
            os.fsync(out.fileno())
        # Exclusive creation also protects the destination if another process creates it mid-backup.
        with sealed.open("rb") as inp, destination.open("xb") as out:
            try:
                shutil.copyfileobj(inp, out, CHUNK)
                out.flush()
                os.fsync(out.fileno())
            except BaseException:
                out.close()
                destination.unlink(missing_ok=True)
                raise


def restore(source, destination, password):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    check(not destination.exists() and not destination.is_symlink(), "Restore requires a new directory")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp, source.open("rb") as inp:
        root = Path(temp)
        header = inp.read(len(MAGIC)+28)
        check(header.startswith(MAGIC) and len(header) == len(MAGIC)+28, "Invalid backup format")
        length = inp.seek(0, os.SEEK_END)-len(header)-16
        check(length > 0, "Truncated backup")
        inp.seek(-16, os.SEEK_END)
        tag = inp.read(16)
        inp.seek(len(header))
        key = derive(password, header[-28:-12])
        dec = Cipher(algorithms.AES(key), modes.GCM(header[-12:], tag)).decryptor()
        dec.authenticate_additional_data(header)
        with (root / "snapshot").open("xb") as out:
            while length:
                chunk = inp.read(min(length, CHUNK))
                check(chunk, "Truncated backup")
                length -= len(chunk)
                out.write(dec.update(chunk))
            out.write(dec.finalize())  # Authenticate before opening the archive.
        restored = root / "data"
        restored.mkdir(mode=0o700)
        with zipfile.ZipFile(root / "snapshot") as archive:
            for member in archive.infolist():
                check(member.compress_type == zipfile.ZIP_STORED, "Unexpected archive compression")
                path = local_file(restored, member.filename)
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with archive.open(member) as src, path.open("xb") as out:
                    shutil.copyfileobj(src, out, CHUNK)
                path.chmod(0o600)
        check((restored / "vault.key").is_file(), "Missing vault key")
        integrity((restored / "state.db").resolve())
        check(not destination.exists(), "Restore destination was created during extraction")
        restored.rename(destination)


def retain(base, days, apply=False):
    check(1 <= days <= 36500, "Use an archive age from 1 to 36500 days")
    with exclusive(base), contextlib.closing(sqlite3.connect(base / "state.db")) as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute("""
            SELECT m.id,m.blob_sha256 FROM messages m
            JOIN archived_messages a ON m.id=a.msg_id JOIN archive_dates d ON m.id=d.msg_id
            WHERE m.blob_sha256!='' AND d.archived_at<=?
            AND NOT EXISTS(SELECT 1 FROM pending_imports p WHERE p.sha256=m.blob_sha256)
            AND NOT EXISTS(SELECT 1 FROM targets t LEFT JOIN outbox_dispatches o ON o.target_id=t.id
              WHERE t.msg_id=m.id AND (t.decision_state IN ('QUEUED','SENDING','DELIVERY_UNKNOWN')
               OR o.state IN ('QUEUED','SENDING','DELIVERY_UNKNOWN')))""",
            (int(time.time())-days*86400,)).fetchall()
        if not apply:
            return len(rows)
        # Commit summary-only status before removing any data. Interrupted file deletion is resumable.
        db.execute("CREATE TABLE IF NOT EXISTS pending_purge(sha256 TEXT PRIMARY KEY)")
        for mid, sha in rows:
            check(SHA.fullmatch(sha), "Invalid blob key")
            db.execute("UPDATE messages SET blob_sha256='' WHERE id=?", (mid,))
            db.execute("INSERT OR IGNORE INTO pending_purge VALUES(?)", (sha,))
        db.commit()
        for (sha,) in db.execute("SELECT sha256 FROM pending_purge").fetchall():
            check(SHA.fullmatch(sha), "Invalid blob key")
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM messages WHERE blob_sha256=? UNION ALL "
                              "SELECT 1 FROM pending_imports WHERE sha256=?", (sha, sha)).fetchone():
                local_file(base, f"blobs/blobs/{sha[:2]}/{sha}.zblob").unlink(missing_ok=True)
            db.execute("DELETE FROM pending_purge WHERE sha256=?", (sha,))
            db.commit()
        return len(rows)


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        staged = Path(f.name)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    try:
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)


def verify_directory(raw, signature, key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    check(len(raw) <= 4*CHUNK and len(signature) == 64, "Invalid directory size")
    Ed25519PublicKey.from_public_bytes(key).verify(signature, raw)
    data = json.loads(raw)
    check(isinstance(data, dict) and data.get("version") == 1, "Unsupported directory format")
    revision = data.get("revision")
    check(isinstance(revision, int) and revision > 0, "Expected a positive directory revision")
    check(isinstance(data.get("verified_operators"), list) and data["verified_operators"], "Empty directory")
    for row in data["verified_operators"] + data.get("manual_channels", []):
        check(isinstance(row, dict) and row.get("name"), "Unknown provider")
        for field in ("source_url", "webform_url"):
            check(not row.get(field) or row[field].startswith("https://"), "Only HTTPS links are supported")
    return revision


def directory(base, source=None, signature=None, publisher=None):
    with exclusive(base):
        folder = base / "routing"
        check(not folder.is_symlink(), "Invalid routing path")
        folder.mkdir(mode=0o700, exist_ok=True)
        pin, active, previous = (folder / s for s in ("publisher.pub", "active", "previous"))
        check(not any(p.is_symlink() for p in (pin, active, previous)), "Invalid routing file")
        key = pin.read_bytes() if pin.exists() else None
        if publisher:
            check(key is None or key == publisher.read_bytes(), "Publisher key differs from pinned key")
            key = publisher.read_bytes()
        check(key and len(key) == 32, "First install requires a trusted 32-byte Ed25519 public key")

        def load(digest):
            check(SHA.fullmatch(digest), "Invalid routing pointer")
            data = local_file(base, f"routing/{digest}.json").read_bytes()
            check(hashlib.sha256(data).hexdigest() == digest, "Damaged directory")
            sig = local_file(base, f"routing/{digest}.sig").read_bytes()
            return verify_directory(data, sig, key)

        current = active.read_text("ascii") if active.exists() else "bundled"
        if source is not None:
            check(signature and source.stat().st_size <= 4*CHUNK, "Provide the signed directory and its signature")
            data, sig = source.read_bytes(), signature.read_bytes()
            version = verify_directory(data, sig, key)
            check(current == "bundled" or version > load(current), "Revision is not newer")
            new = hashlib.sha256(data).hexdigest()
            atomic(folder / (new+".json"), data)
            atomic(folder / (new+".sig"), sig)
            if not pin.exists():
                atomic(pin, key)
        else:
            check(previous.exists(), "No previous directory")
            new = previous.read_text("ascii")
            version = load(new) if new != "bundled" else "bundled"
        atomic(previous, current.encode("ascii"))
        if new == "bundled":
            active.unlink(missing_ok=True)
        else:
            atomic(active, new.encode("ascii"))
        return version
def qr_urls(path):
    """Decode bounded local image inputs. Never resolve or fetch an extracted URL."""
    from email.parser import BytesParser
    from email.policy import default
    import io
    from urllib.parse import urlsplit
    from PIL import Image
    import zxingcpp

    check(path.stat().st_size <= 25*CHUNK, "File exceeds 25 MiB")
    data = path.read_bytes()
    if path.suffix.lower() == ".eml":
        message = BytesParser(policy=default).parsebytes(data)
        images = (p.get_payload(decode=True) for p in message.walk() if p.get_content_maintype() == "image")
    else:
        images = [data]
    links = set()
    allowed = 48_000_000
    for index, payload in enumerate(images):
        if index >= 40 or allowed <= 0:
            break
        if not payload:
            continue
        try:
            with Image.open(io.BytesIO(payload), formats=["PNG", "JPEG", "GIF", "WEBP", "BMP"]) as im:
                pixels = im.width * im.height
                if pixels > min(allowed, 12_000_000):
                    continue
                allowed -= pixels
                symbols = zxingcpp.read_barcodes(im.convert("L"), formats=zxingcpp.BarcodeFormat.QRCode)
        except (OSError, ValueError, Image.DecompressionBombError):
            continue
        for code in symbols:
            value = code.text.strip()
            if len(value) > 4096 or not value.isprintable() or any(c.isspace() for c in value):
                continue
            try:
                url = urlsplit(value)
                if url.scheme in ("https", "http") and url.hostname:
                    links.add(value)
            except ValueError:
                continue
    return sorted(links)


def sign_in(args):
    cli = args.cli.resolve(strict=True)
    check(cli.is_file(), "Provide the installed spamsheriff-cli executable")
    check(args.address.isascii() and "@" in args.address and args.address.isprintable(), "Invalid mail address")
    if args.provider == "google":
        check(args.google_config, "Choose a Google desktop client configuration")
        from google_auth_oauthlib.flow import InstalledAppFlow
        flow = InstalledAppFlow.from_client_secrets_file(
            str(args.google_config), scopes=["https://mail.google.com/"], autogenerate_code_verifier=True)
        credentials = flow.run_local_server(host="127.0.0.1", port=0, access_type="online",
                                            login_hint=args.address, timeout_seconds=240,
                                            authorization_prompt_message="Continue in the browser.")
        token = credentials.token
        from datetime import timezone
        until = int(credentials.expiry.replace(tzinfo=timezone.utc).timestamp())
    else:
        check(args.client_id, "Provide a Microsoft public application client ID")
        import msal
        app = msal.PublicClientApplication(args.client_id, authority="https://login.microsoftonline.com/common")
        result = app.acquire_token_interactive(
            scopes=["https://outlook.office.com/IMAP.AccessAsUser.All", "https://outlook.office.com/SMTP.Send"],
            login_hint=args.address, timeout=240)
        check("access_token" in result, "Browser authorization was declined or failed")
        token = result["access_token"]
        until = int(time.time()) + int(result["expires_in"])
    check(token and until > time.time()+60, "The provider did not issue a usable access token")
    payload = f"{args.provider}\n{args.address}\n{until-30}\n{token}\n".encode("ascii")
    result = subprocess.run([cli, "--oauth-import", "--data-dir", args.state.resolve()],
                            input=payload, capture_output=True, timeout=45)
    check(result.returncode == 0, "Could not update profiles. Check the CLI version and state directory.")
    print("Saved IMAP and SMTP profiles. Sign in again when this access expires at",
          time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until-30)))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    def local(name):
        sub = commands.add_parser(name)
        sub.add_argument("state", type=Path, help="SpamSheriff state directory")
        return sub
    local("backup").add_argument("file", type=Path)
    cmd = commands.add_parser("restore")
    cmd.add_argument("file", type=Path)
    cmd.add_argument("destination", type=Path)
    cmd = local("retain")
    cmd.add_argument("--days", type=int, required=True)
    cmd.add_argument("--apply", action="store_true", help="Permanently discard eligible originals")
    cmd = local("install-directory")
    cmd.add_argument("source", type=Path)
    cmd.add_argument("signature", type=Path)
    cmd.add_argument("--publisher", type=Path, help="Trusted raw Ed25519 public key, for the first install")
    local("rollback-directory")
    commands.add_parser("qr").add_argument("file", type=Path)
    cmd = local("sign-in")
    cmd.add_argument("provider", choices=["google", "microsoft"])
    cmd.add_argument("address")
    cmd.add_argument("--cli", type=Path, required=True)
    cmd.add_argument("--client-id")
    cmd.add_argument("--google-config", type=Path)
    args = parser.parse_args()
    if args.command == "backup":
        password = getpass.getpass("Backup passphrase: ")
        check(password == getpass.getpass("Confirm passphrase: "), "Passphrases differ")
        backup(args.state, args.file, password)
        print("Encrypted backup saved.")
    elif args.command == "restore":
        restore(args.file, args.destination, getpass.getpass("Backup passphrase: "))
        print("Restored to a new directory.")
    elif args.command == "retain":
        n = retain(args.state, args.days, args.apply)
        print(n, "archived originals removed." if args.apply else "eligible archived originals. Preview only.")
    elif args.command == "install-directory":
        print("Installed revision", directory(args.state, args.source, args.signature, args.publisher))
    elif args.command == "rollback-directory":
        print("Restored directory", directory(args.state))
    elif args.command == "qr":
        print(json.dumps(qr_urls(args.file), indent=2))
    else:
        sign_in(args)


if __name__ == "__main__":
    try:
        main()
    except ImportError as exc:
        sys.exit(f"Install the optional dependency {exc.name} first. See docs/maintenance.md.")
    except Exception as exc:
        # Provider exceptions can contain access URLs. Never log their text.
        if "sign-in" in sys.argv:
            sys.exit("Browser sign-in failed. Check the application registration, account and consent.")
        sys.exit(str(exc) if isinstance(exc, (OSError, sqlite3.Error, ValueError)) and str(exc)
                 else "Verification failed. Check the file, publisher or passphrase.")
