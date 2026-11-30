"""FastAPI front-end for the SecureVault lab demo.

The page at `/` and the `/api/...` endpoints reuse the same crypto
helpers as the CLI. Uploads and keys are kept in memory for the
request only — nothing is written to disk, and file contents are
never logged. This is a coursework demo, not a production vault.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response

from securevault import __version__
from securevault.crypto import (
    RSA_KEY_SIZE,
    SecureVaultError,
    decrypt_bytes,
    encrypt_bytes,
    generate_keypair_bytes,
    load_private_key_bytes,
    load_public_key_bytes,
    sign_bytes,
    verify_bytes,
)

MAX_UPLOAD_BYTES = 1_048_576  # 1 MiB
MAX_PEM_BYTES = 16_384
MAX_PASSWORD_BYTES = 1_024
STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="SecureVault",
    version=__version__,
    description=(
        "CSSF3025 lab demo: AES-256-GCM + RSA-OAEP hybrid encryption "
        "and RSA-PSS signatures. Lab use only — do not upload real "
        "secrets or real keys."
    ),
    docs_url=None,
    redoc_url=None,
)


def _limit_text(value: str, *, field: str, max_bytes: int) -> bytes:
    data = value.encode("utf-8")
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"{field} exceeds the {max_bytes} byte demo limit.",
        )
    return data


async def _read_upload(upload: UploadFile, *, field: str) -> bytes:
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"{field} exceeds the 1 MB demo limit.",
        )
    return data


async def _optional_upload(upload: Optional[UploadFile]) -> bytes:
    if upload is None:
        return b""
    # An empty file input still arrives as an UploadFile with no name.
    if not upload.filename and upload.content_type is None:
        data = await upload.read(1)
        if not data:
            return b""
        # Unlikely, but if there was a byte, treat the rest as an upload.
        rest = await upload.read(MAX_UPLOAD_BYTES)
        blob = data + rest
        if len(blob) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="upload exceeds the 1 MB demo limit.",
            )
        return blob
    return await _read_upload(upload, field=upload.filename or "upload")


def _pem_from(upload_bytes: bytes, text: Optional[str], *, field: str) -> bytes:
    if upload_bytes:
        if len(upload_bytes) > MAX_PEM_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"{field} exceeds the {MAX_PEM_BYTES} byte demo limit.",
            )
        return upload_bytes
    if text and text.strip():
        return _limit_text(text.strip(), field=field, max_bytes=MAX_PEM_BYTES)
    raise HTTPException(status_code=400, detail=f"A {field} is required.")


def _safe_filename(name: Optional[str], default: str) -> str:
    base = Path(name or "").name
    if not base or base in {".", ".."}:
        return default
    return base


def _attachment(content: bytes, filename: str, content_type: str) -> Response:
    ascii_name = filename.encode("ascii", "ignore").decode("ascii") or "download"
    quoted = quote(filename)
    return Response(
        content=content,
        media_type=content_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quoted}'
            ),
        },
    )


def _http_vault(exc: SecureVaultError) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    page = STATIC_DIR / "index.html"
    if not page.is_file():
        raise HTTPException(status_code=500, detail="The demo page is missing.")
    return HTMLResponse(page.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "version": __version__,
        "lab_demo_only": True,
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "key_size": RSA_KEY_SIZE,
    }


@app.post("/api/keygen")
def keygen(password: Annotated[str, Form()] = "") -> dict:
    if not password:
        raise HTTPException(status_code=400, detail="A non-empty password is required.")
    pw = _limit_text(password, field="password", max_bytes=MAX_PASSWORD_BYTES)
    try:
        priv_pem, pub_pem = generate_keypair_bytes(pw)
    except SecureVaultError as exc:
        raise _http_vault(exc) from exc
    return {
        "private_pem": priv_pem.decode("ascii"),
        "public_pem": pub_pem.decode("ascii"),
        "key_size": RSA_KEY_SIZE,
        "note": "This is a throwaway demo key pair. Do not use it for real secrets.",
    }


@app.post("/api/encrypt")
async def encrypt(
    file: Annotated[UploadFile, File()],
    public_pem: Annotated[Optional[UploadFile], File()] = None,
    public_pem_text: Annotated[Optional[str], Form()] = None,
) -> Response:
    plaintext = await _read_upload(file, field=file.filename or "file")
    pem = _pem_from(
        await _optional_upload(public_pem),
        public_pem_text,
        field="public key",
    )
    try:
        public_key = load_public_key_bytes(pem)
        blob = encrypt_bytes(plaintext, public_key)
    except SecureVaultError as exc:
        raise _http_vault(exc) from exc
    name = _safe_filename(file.filename, "file") + ".sv"
    return _attachment(blob, name, "application/octet-stream")


@app.post("/api/decrypt")
async def decrypt(
    file: Annotated[UploadFile, File()],
    password: Annotated[str, Form()] = "",
    private_pem: Annotated[Optional[UploadFile], File()] = None,
    private_pem_text: Annotated[Optional[str], Form()] = None,
) -> Response:
    if not password:
        raise HTTPException(status_code=400, detail="A non-empty password is required.")
    blob = await _read_upload(file, field=file.filename or "file")
    pem = _pem_from(
        await _optional_upload(private_pem),
        private_pem_text,
        field="private key",
    )
    pw = _limit_text(password, field="password", max_bytes=MAX_PASSWORD_BYTES)
    try:
        private_key = load_private_key_bytes(pem, pw)
        plaintext = decrypt_bytes(blob, private_key)
    except SecureVaultError as exc:
        raise _http_vault(exc) from exc
    name = _safe_filename(file.filename, "file.sv")
    if name.endswith(".sv"):
        name = name[:-3] or "recovered.bin"
    else:
        name = f"recovered-{name}"
    return _attachment(plaintext, name, "application/octet-stream")


@app.post("/api/sign")
async def sign(
    file: Annotated[UploadFile, File()],
    password: Annotated[str, Form()] = "",
    private_pem: Annotated[Optional[UploadFile], File()] = None,
    private_pem_text: Annotated[Optional[str], Form()] = None,
) -> Response:
    if not password:
        raise HTTPException(status_code=400, detail="A non-empty password is required.")
    message = await _read_upload(file, field=file.filename or "file")
    pem = _pem_from(
        await _optional_upload(private_pem),
        private_pem_text,
        field="private key",
    )
    pw = _limit_text(password, field="password", max_bytes=MAX_PASSWORD_BYTES)
    try:
        private_key = load_private_key_bytes(pem, pw)
        signature = sign_bytes(message, private_key)
    except SecureVaultError as exc:
        raise _http_vault(exc) from exc
    name = _safe_filename(file.filename, "file") + ".sig"
    return _attachment(signature, name, "application/octet-stream")


@app.post("/api/verify")
async def verify(
    file: Annotated[UploadFile, File()],
    signature: Annotated[UploadFile, File()],
    public_pem: Annotated[Optional[UploadFile], File()] = None,
    public_pem_text: Annotated[Optional[str], Form()] = None,
) -> dict:
    message = await _read_upload(file, field=file.filename or "file")
    sig = await _read_upload(signature, field=signature.filename or "signature")
    pem = _pem_from(
        await _optional_upload(public_pem),
        public_pem_text,
        field="public key",
    )
    try:
        public_key = load_public_key_bytes(pem)
        verify_bytes(message, sig, public_key)
    except SecureVaultError as exc:
        return {"valid": False, "message": str(exc)}
    return {"valid": True, "message": "Signature is valid."}
