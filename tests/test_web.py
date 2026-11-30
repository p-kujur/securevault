"""Tests for the SecureVault FastAPI endpoints.

These do not change the CLI tests in test_securevault.py. They talk
to the in-memory TestClient only — no files are written to disk.
"""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient

from securevault import __version__
from securevault.web import MAX_UPLOAD_BYTES, SAMPLE_TEXT, app

PASSWORD = "lab-demo-password"
PLAINTEXT = b"This is a confidential lab note for CSSF3025 SecureVault.\n"


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


@pytest.fixture(scope="module")
def keys(client: TestClient):
    response = client.post("/api/keygen", data={"password": PASSWORD})
    assert response.status_code == 200, response.text
    body = response.json()
    return {
        "private_pem": body["private_pem"],
        "public_pem": body["public_pem"],
    }


def test_index_serves_html_with_lab_banner(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    text = response.text
    lowered = text.lower()
    assert "lab demo only" in lowered
    assert "don't upload real secrets or real keys" in lowered or "don’t upload real secrets or real keys" in lowered
    assert "securevault" in lowered
    assert "Encrypt &amp; Decrypt" in text or "Encrypt & Decrypt" in text
    assert "Sign &amp; Verify" in text or "Sign & Verify" in text
    assert "1-Click Tamper Demo" in text
    assert "Generate Demo Keys" in text
    assert "Show / Upload Keys" in text
    assert "/api/hash" not in text
    assert "HMAC-SHA256" not in text
    assert "hmac-key" not in lowered


def test_health(client: TestClient):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["lab_demo_only"] is True
    assert body["max_upload_bytes"] == MAX_UPLOAD_BYTES
    assert body["key_size"] == 2048


def test_keygen_requires_password(client: TestClient):
    response = client.post("/api/keygen", data={"password": ""})
    assert response.status_code == 400


def test_hash_endpoint_removed(client: TestClient):
    response = client.post(
        "/api/hash",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
    )
    assert response.status_code == 404


def test_encrypt_decrypt_roundtrip(client: TestClient, keys):
    enc = client.post(
        "/api/encrypt",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={"public_pem_text": keys["public_pem"]},
    )
    assert enc.status_code == 200, enc.text
    assert enc.content.startswith(b"SV01")
    disposition = enc.headers.get("content-disposition", "")
    assert "note.txt.sv" in disposition

    dec = client.post(
        "/api/decrypt",
        files={"file": ("note.txt.sv", io.BytesIO(enc.content), "application/octet-stream")},
        data={
            "private_pem_text": keys["private_pem"],
            "password": PASSWORD,
        },
    )
    assert dec.status_code == 200, dec.text
    assert dec.content == PLAINTEXT


def test_decrypt_detects_tampered_ciphertext(client: TestClient, keys):
    enc = client.post(
        "/api/encrypt",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={"public_pem_text": keys["public_pem"]},
    )
    assert enc.status_code == 200
    tampered = bytearray(enc.content)
    tampered[-20] ^= 0x01

    dec = client.post(
        "/api/decrypt",
        files={"file": ("note.txt.sv", io.BytesIO(bytes(tampered)), "application/octet-stream")},
        data={
            "private_pem_text": keys["private_pem"],
            "password": PASSWORD,
        },
    )
    assert dec.status_code == 400
    assert "tampered" in dec.json()["detail"].lower()


def test_decrypt_wrong_password(client: TestClient, keys):
    enc = client.post(
        "/api/encrypt",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={"public_pem_text": keys["public_pem"]},
    )
    dec = client.post(
        "/api/decrypt",
        files={"file": ("note.txt.sv", io.BytesIO(enc.content), "application/octet-stream")},
        data={
            "private_pem_text": keys["private_pem"],
            "password": "not-the-password",
        },
    )
    assert dec.status_code == 400
    assert "password" in dec.json()["detail"].lower()


def test_decrypt_wrong_key(client: TestClient, keys):
    other = client.post("/api/keygen", data={"password": PASSWORD})
    assert other.status_code == 200
    enc = client.post(
        "/api/encrypt",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={"public_pem_text": keys["public_pem"]},
    )
    dec = client.post(
        "/api/decrypt",
        files={"file": ("note.txt.sv", io.BytesIO(enc.content), "application/octet-stream")},
        data={
            "private_pem_text": other.json()["private_pem"],
            "password": PASSWORD,
        },
    )
    assert dec.status_code == 400
    assert "wrong private key" in dec.json()["detail"].lower()


def test_sign_and_verify(client: TestClient, keys):
    signed = client.post(
        "/api/sign",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={
            "private_pem_text": keys["private_pem"],
            "password": PASSWORD,
        },
    )
    assert signed.status_code == 200, signed.text
    assert "note.txt.sig" in signed.headers.get("content-disposition", "")

    ok = client.post(
        "/api/verify",
        files={
            "file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain"),
            "signature": ("note.txt.sig", io.BytesIO(signed.content), "application/octet-stream"),
        },
        data={"public_pem_text": keys["public_pem"]},
    )
    assert ok.status_code == 200
    assert ok.json()["valid"] is True


def test_verify_detects_tampered_file(client: TestClient, keys):
    signed = client.post(
        "/api/sign",
        files={"file": ("note.txt", io.BytesIO(PLAINTEXT), "text/plain")},
        data={
            "private_pem_text": keys["private_pem"],
            "password": PASSWORD,
        },
    )
    changed = bytearray(PLAINTEXT)
    changed[0] ^= 0x01
    result = client.post(
        "/api/verify",
        files={
            "file": ("note.txt", io.BytesIO(bytes(changed)), "text/plain"),
            "signature": ("note.txt.sig", io.BytesIO(signed.content), "application/octet-stream"),
        },
        data={"public_pem_text": keys["public_pem"]},
    )
    assert result.status_code == 200
    body = result.json()
    assert body["valid"] is False
    assert "failed" in body["message"].lower()


def test_upload_over_1mb_rejected(client: TestClient, keys):
    too_big = b"A" * (MAX_UPLOAD_BYTES + 1)
    response = client.post(
        "/api/encrypt",
        files={"file": ("big.bin", io.BytesIO(too_big), "application/octet-stream")},
        data={"public_pem_text": keys["public_pem"]},
    )
    assert response.status_code == 413
    assert "1 mb" in response.json()["detail"].lower()


def test_tamper_demo_full_flow(client: TestClient):
    response = client.post("/api/tamper-demo", data={"text": SAMPLE_TEXT})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["keygen"]["ok"] is True
    assert body["keygen"]["key_size"] == 2048
    assert body["decrypt"]["matches_original"] is True
    assert body["encrypt"]["format"] == "SV01"
    assert body["encrypt"]["ciphertext_bytes"] > 0
    assert body["ciphertext_tamper"]["decrypt_failed"] is True
    assert body["ciphertext_tamper"]["label"] == "TAMPER DETECTED"
    assert "tampered" in (body["ciphertext_tamper"]["error"] or "").lower()
    assert body["verify"]["ok"] is True
    assert body["signature_tamper"]["verify_failed"] is True
    assert body["signature_tamper"]["label"] == "TAMPER DETECTED"
    assert "sha256" not in body
    assert "hmac_sha256" not in body
    assert "sha256_original" not in body
    assert "sha256_after_tamper" not in body.get("signature_tamper", {})
