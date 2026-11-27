# SecureVault

A small command-line tool for **file encryption** and **digital signatures**.

This is a lab project for **CSSF3025 Cyber Security** (UPES). It is meant to
show the Unit III ideas in working code: symmetric cryptography, asymmetric
cryptography, message authentication, digital signatures, and a common
application of all of them together (hybrid encryption).

The tool is for coursework and local demos only. It is not a production vault.

## What it does

| Command | What happens |
| --- | --- |
| `keygen` | Builds an RSA-2048 key pair. The private key is stored as a password-protected PEM file. |
| `encrypt` / `decrypt` | Hybrid encryption: the file is encrypted with AES-256-GCM, and that AES key is wrapped with RSA-OAEP. Everything is stored in one output file. |
| `sign` / `verify` | RSA-PSS signatures over a file, using SHA-256. |
| `hash` | SHA-256 of a file, with an optional HMAC-SHA256 (message authentication). |

A `demo.sh` script runs the full flow on a sample text file, then flips one
byte and shows that decrypt and verify both fail.

## Setup

You need Python 3.10 or newer. From this directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, activate with `.venv\Scripts\activate`.

## Usage

All commands are run from the project root, with the virtual environment
active.

### 1. Generate a key pair

```bash
python -m securevault keygen \
  --priv keys/private.pem \
  --pub  keys/public.pem
```

You will be asked for a password (or pass `--password` / `--password-file` in
a lab script). Keep the private key private. The public key can be shared.

### 2. Encrypt and decrypt a file

```bash
python -m securevault encrypt \
  --in  note.txt \
  --out note.txt.sv \
  --pub keys/public.pem

python -m securevault decrypt \
  --in   note.txt.sv \
  --out  note.recovered.txt \
  --priv keys/private.pem
```

Only the holder of the matching private key can unwrap the AES key and
recover the file.

### 3. Sign and verify a file

```bash
python -m securevault sign \
  --in   note.txt \
  --sig  note.txt.sig \
  --priv keys/private.pem

python -m securevault verify \
  --in  note.txt \
  --sig note.txt.sig \
  --pub keys/public.pem
```

Verification checks two things at once: the file has not been changed, and
it was signed by the owner of the matching private key.

### 4. Hash a file (and optional HMAC)

```bash
python -m securevault hash --in note.txt
python -m securevault hash --in note.txt --hmac-key 'a-shared-secret'
```

SHA-256 is a fingerprint of the file. HMAC-SHA256 is a fingerprint that also
needs a shared secret, so it can detect both change and (if the key is kept
secret) forgery.

## Run the demo

```bash
chmod +x demo.sh
./demo.sh
```

The script creates a sample file under `demo_work/`, generates keys, encrypts,
decrypts, signs, verifies, then:

1. Flips one byte of the encrypted file and shows that **decrypt fails**
   (AES-GCM authentication tag mismatch).
2. Flips one byte of the signed file and shows that **verify fails**
   (RSA-PSS signature mismatch). It also prints the new SHA-256 so you can
   see the hash change.

## Run the tests

```bash
python -m pytest -v
```

The tests cover a successful encrypt/decrypt round-trip, tamper detection on
ciphertext and on a signed file, decryption with the wrong private key, and
a few related checks (wrong password, hash/HMAC change).

## How the crypto maps to Unit III

Unit III of CSSF3025 is **Cryptography and Cryptanalysis** (15 lecture hours).
The syllabus topics are: introduction to cryptography, symmetric key
cryptography, asymmetric key cryptography, message authentication, digital
signatures, and applications of cryptography.

| Syllabus topic | What SecureVault uses | Why it is here |
| --- | --- | --- |
| Introduction to cryptography | Confidentiality, integrity, authenticity, and non-repudiation as separate goals | Encryption hides content. Hashes and MACs detect change. Signatures also bind a signer. |
| Symmetric key cryptography | AES-256-GCM | A single secret key encrypts the file quickly. GCM also produces an authentication tag, so a flipped byte is detected. |
| Asymmetric key cryptography | RSA-2048 with OAEP (key wrap) and PSS (signatures) | The AES session key is encrypted to the recipient's public key. Only their private key can unwrap it. |
| Message authentication | HMAC-SHA256, and the GCM tag | HMAC needs a shared secret and shows that a file came from someone who knows that secret. GCM does the same job for the ciphertext. |
| Digital signatures | RSA-PSS with SHA-256 | The sender signs with a private key; anyone can verify with the public key. Unlike HMAC, the verifier cannot forge the signature. |
| Applications of cryptography | Hybrid encryption of a file, plus signing | Symmetric crypto is fast for large files; asymmetric crypto solves key distribution. Real tools (TLS, age, OpenPGP) use the same pattern. |

The project also touches **Unit IV (Cyber Law)** in a small way: under the
Information Technology Act, 2000, a digital signature is a legally recognised
way to authenticate an electronic record. The RSA-PSS signatures in this tool
are a technical demonstration of that idea, not a qualified legal signature
under the Act.

## File format (for the encrypted output)

The `.sv` file is a single blob:

```
4 bytes   magic            "SV01"
2 bytes   wrapped_key_len  length of the RSA-wrapped AES key
N bytes   wrapped_key      AES-256 key, encrypted with RSA-OAEP
12 bytes  nonce            random nonce for AES-GCM
rest      ciphertext+tag   AES-256-GCM output (16-byte tag at the end)
```

The header is passed to AES-GCM as associated data, so changing the wrapped
key or the magic also fails authentication.

## Project layout

```
securevault/          Python package (crypto, CLI, and web app)
securevault/static/   single-page UI served at /
tests/                pytest checks (CLI crypto and web endpoints)
demo.sh               end-to-end lab demo, including tamper checks
requirements.txt      pinned dependencies
pyproject.toml        package metadata and the Vercel entrypoint
```

## Design notes (useful for a viva)

- **Why hybrid encryption?** RSA is too slow and size-limited to encrypt a
  whole file. AES is fast, but you need a way to give the AES key only to
  the intended recipient. Wrapping that key with RSA-OAEP is the usual fix.
- **Why GCM, not just AES-CBC?** GCM is an AEAD mode: it encrypts and
  authenticates. A one-byte change is rejected instead of decrypting to
  garbage.
- **Why PSS and OAEP, not PKCS#1 v1.5?** Both are the modern, recommended
  RSA paddings. PKCS#1 v1.5 has known weaknesses in some settings.
- **HMAC vs a digital signature.** HMAC uses a shared secret: anyone who can
  check it can also create it. A signature uses a private key only the signer
  has, which is why it can support non-repudiation.
- **Do not invent your own crypto.** All primitives come from the
  `cryptography` library.


## Hosting

SecureVault can also run as a small website. A FastAPI app serves one page
at `/` and exposes the same operations as the CLI under `/api/...`
(keygen, encrypt, decrypt, sign, verify, hash, and a one-click
`/api/tamper-demo`).

The page is a **lab demo only**. Do not upload real secrets, real private
keys, or personal files. Uploads stay in memory for the request (they are
not written to disk), they are never logged, and they are capped at 1 MB.

The deepfake detection project used GitHub + Vercel for the public page,
and Modal for a heavy ML model. SecureVault has no model to host, so
**Vercel alone is enough**: the FastAPI app and the page run as one
Python function.

### Run the web app locally

From this directory, with the virtual environment active:

```bash
pip install -r requirements.txt
uvicorn securevault.web:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/ in a browser. The CLI is unchanged:
`python -m securevault --help` still works.

### Deploy to Vercel from a GitHub repo

Nothing has been pushed or deployed yet. When you are ready:

1. Create a GitHub repository (suggested name: `p-kujur/securevault`) and
   push this project. Do not commit `.venv/`, `demo_work/`, or private keys
   (those paths are in `.gitignore`).
2. Go to [vercel.com](https://vercel.com), sign in with GitHub, and import
   the repository.
3. Leave the framework preset as FastAPI. Vercel should detect it from
   the dependencies. Do **not** set a static output directory or a custom
   build command (those would skip the Python app). The entrypoint is
   declared in `pyproject.toml`:

   ```toml
   [tool.vercel]
   entrypoint = "securevault.web:app"
   ```

   That line is required. Without it, a FastAPI app in a custom module
   can fail the Vercel build.
4. Deploy. You will get a public URL such as
   `https://securevault.vercel.app` to open in the viva.

Python on Vercel should be 3.12 or 3.13. This repo pins **3.13** in
`.python-version` (Vercel's current default is 3.12 if the file is
missing). The `cryptography` wheel is a few megabytes, well under
Vercel's function size limits — unlike a PyTorch / CLIP stack, it does
not need a separate compute host.

A `vercel.json` is intentionally omitted. The FastAPI preset already
routes every request to the Python app, and an output-directory setting
(as used for the static deepfake frontend) would break this deploy.

## License

Written for a university lab exercise. Use and modify it for coursework.
