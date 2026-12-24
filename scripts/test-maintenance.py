"""Run with SPAMSHERIFF_CLI pointing at the development CLI. Only synthetic mail is used."""
import contextlib
from email.message import EmailMessage
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import spamsheriff_tools as tools


CLI = Path(os.getenv("SPAMSHERIFF_CLI", "build/ui-review/bin/spamsheriff-cli")).resolve()


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.state = self.dir / "state"
        mail = self.dir / "offline.eml"
        mail.write_bytes(b"From: sender@sender.invalid\r\nTo: review@local.invalid\r\n"
                         b"Message-ID: <offline@example.invalid>\r\nSubject: Hello test\r\n\r\nOriginal.\r\n")
        self.cli("--analyze", mail, "--dry-run", "--json")

    def cli(self, *args, payload=b"", state=None):
        env = dict(os.environ, SPAMSHERIFF_DNS_SERVERS="127.0.0.1:65532", HOME=str(self.dir))
        return subprocess.run([CLI, "--data-dir", state or self.state, *args], input=payload, env=env,
                              check=True, capture_output=True, timeout=30)

    def test_backup_restore(self):
        path = self.dir / "saved.ssb"
        output = self.dir / "restored"
        tools.backup(self.state, path, "disposable test passphrase")
        self.assertNotIn(b"Hello test", path.read_bytes())
        with self.assertRaises(InvalidTag):
            tools.restore(path, output, "wrong")
        self.assertFalse(output.exists())
        tools.restore(path, output, "disposable test passphrase")
        self.cli("--json", state=output)
        blobs = list(self.state.rglob("*.zblob"))
        self.assertTrue(blobs)
        for file in blobs:
            self.assertEqual(file.read_bytes(), (output / file.relative_to(self.state)).read_bytes())
        self.assertEqual((self.state / "vault.key").read_bytes(), (output / "vault.key").read_bytes())
        with self.assertRaises(ValueError):
            tools.restore(path, output, "disposable test passphrase")
        contents = bytearray(path.read_bytes())
        contents[len(contents)//2] ^= 1
        path.write_bytes(contents)
        with self.assertRaises(InvalidTag):
            tools.restore(path, self.dir / "damaged", "disposable test passphrase")
        self.assertFalse((self.dir / "damaged").exists())
        with self.assertRaises(ValueError):
            tools.local_file(output, "../state.db")

    def test_age_and_cleanup_recovery(self):
        with contextlib.closing(sqlite3.connect(self.state / "state.db")) as db:
            self.assertEqual(tools.retain(self.state, 30), 0)
            db.execute("INSERT INTO archived_messages SELECT id FROM messages")
            db.commit()
            self.assertEqual(tools.retain(self.state, 30), 0)
            db.execute("UPDATE archive_dates SET archived_at=0")
            sha, = db.execute("SELECT blob_sha256 FROM messages").fetchone()
            db.commit()
            self.assertEqual(tools.retain(self.state, 30), 1)
            blob, = self.state.rglob("*.zblob")
            self.assertTrue(blob.exists())
            db.execute("INSERT INTO pending_imports VALUES(?)", (sha,))
            db.commit()
            self.assertEqual(tools.retain(self.state, 30), 0)
            db.execute("DELETE FROM pending_imports")
            db.commit()
            self.assertEqual(tools.retain(self.state, 30, True), 1)
            self.assertFalse(blob.exists())
            self.assertEqual(db.execute("SELECT blob_sha256,subject_utf8 FROM messages").fetchone(),
                             ("", "Hello test"))
            blob.write_bytes(b"mock interrupted cleanup")
            db.execute("INSERT INTO pending_purge VALUES(?)", (sha,))
            db.commit()
            self.assertEqual(tools.retain(self.state, 30, True), 0)
            self.assertFalse(blob.exists())
        self.cli("--json")

    def test_reply_intake_and_duplicate_notice(self):
        with contextlib.closing(sqlite3.connect(self.state / "state.db")) as db:
            mid, = db.execute("SELECT id FROM messages").fetchone()
            pid = db.execute("INSERT INTO profiles(kind,label,host,port,tls_mode) "
                             "VALUES('smtp','Test','test.invalid',587,'STARTTLS')").lastrowid
            tid = db.execute("INSERT INTO targets(msg_id,role,abuse_contact,contact_kind,evidence_class,decision_state)"
                             " VALUES(?,'provider','desk@example.invalid','email_arf','A','ACCEPTED')",
                             (mid,)).lastrowid
            db.execute("INSERT INTO outbox_dispatches(target_id,profile_id,arf_message_id,dedup_key,state,"
                       "created_at,sent_at) VALUES(?,?,'<arf-reply@example.invalid>','unique','ACCEPTED',1,5)",
                       (tid, pid))
            db.commit()
            path = self.dir / "notice.eml"
            path.write_bytes(b"From: desk@example.invalid\r\nSubject: Re: report\r\n"
                             b"Message-ID: <r1@example.invalid>\r\nIn-Reply-To: <arf-reply@example.invalid>\r\n"
                             b"\r\nReceived your complaint. No resolution yet.\r\n")
            for _ in range(2):
                self.cli("--analyze", path, "--dry-run", "--json")
            path.write_bytes(b"From: postmaster@example.invalid\r\nSubject: Delivery failed\r\n"
                             b"Original-Message-ID: <arf-reply@example.invalid>\r\n"
                             b"Message-ID: <r2@example.invalid>\r\nContent-Type: message/delivery-status\r\n"
                             b"\r\nAction: failed\r\nStatus: 5.0.0\r\n")
            self.cli("--analyze", path, "--dry-run", "--json")
            rows = db.execute("SELECT target_id,bounce FROM case_replies ORDER BY id").fetchall()
            self.assertEqual(rows, [(None, 0), (None, 1)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM case_events").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM messages").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT state FROM outbox_dispatches").fetchone(), ("ACCEPTED",))

    def test_interrupted_import(self):
        with contextlib.closing(sqlite3.connect(self.state / "state.db")) as db:
            db.execute("PRAGMA foreign_keys=ON")
            sha, = db.execute("SELECT blob_sha256 FROM messages").fetchone()
            db.execute("INSERT INTO pending_imports VALUES(?)", (sha,))
            db.execute("DELETE FROM messages")
            db.commit()
            path = self.dir / "second.eml"
            path.write_bytes(b"From: new@example.invalid\r\nSubject: Second test\r\n\r\nContent.\r\n")
            self.cli("--analyze", path, "--dry-run", "--json")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM messages").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM pending_imports").fetchone(), (0,))

    def test_directory(self):
        data = json.loads((Path(__file__).resolve().parents[1] / "data/abuse_routing.json").read_text())
        signer = Ed25519PrivateKey.generate()
        publisher = self.dir / "key.pub"
        publisher.write_bytes(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        path, sig = self.dir / "rules.json", self.dir / "rules.sig"
        for version in (5, 6):
            data["revision"] = version
            path.write_bytes(json.dumps(data).encode())
            sig.write_bytes(signer.sign(path.read_bytes()))
            self.assertEqual(tools.directory(self.state, path, sig, publisher), version)
            self.cli("--json")
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaises(InvalidSignature):
            tools.directory(self.state, path, sig)
        self.assertEqual(tools.directory(self.state), 5)
        self.assertEqual(tools.directory(self.state), 6)

    def test_browser_profile_import(self):
        # No real provider or credential is involved.
        payload = f"google\nreader@example.org\n{int(time.time())+600}\nmock.token\n".encode()
        for _ in range(2):
            result = self.cli("--oauth-import", payload=payload)
            self.assertNotIn(b"mock.token", result.stdout+result.stderr)
        with contextlib.closing(sqlite3.connect(self.state / "state.db")) as db:
            rows = db.execute("SELECT host,secret_ref FROM profiles").fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual({p[0] for p in rows}, {"imap.gmail.com", "smtp.gmail.com"})
            self.assertTrue(all(p[1] and "mock.token" not in p[1] for p in rows))

    def test_offline_qr(self):
        from PIL import Image
        import zxingcpp
        url = "https://offer.example.invalid/claim"
        symbol = zxingcpp.create_barcode(url, zxingcpp.BarcodeFormat.QRCode)
        stream = io.BytesIO()
        Image.fromarray(zxingcpp.write_barcode_to_image(symbol, scale=5)).save(stream, "PNG")
        file = self.dir / "qr.png"
        file.write_bytes(stream.getvalue())
        self.assertEqual(tools.qr_urls(file), [url])
        mail = EmailMessage()
        mail.set_content("image")
        mail.add_attachment(file.read_bytes(), maintype="image", subtype="png")
        path = self.dir / "test.eml"
        path.write_bytes(mail.as_bytes())
        self.assertEqual(tools.qr_urls(path), [url])


if __name__ == "__main__":
    unittest.main()
