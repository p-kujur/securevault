# SecureVault: A File Encryption and Digital Signature Tool

**Project report**  
Course: CSSF3025 Cyber Security, UPES  
Tool: SecureVault (Python command-line program and a small lab web page)

This report describes a small lab project that encrypts files, checks them for tampering, and signs them. The results quoted later are copied from real runs of `demo.sh`, `pytest`, and a local web-server check, saved in `demo_output.txt`, `test_output.txt`, `test_output_web.txt` and `web_demo_output.txt`. They have not been rewritten.

---

## 1. Aim

The aim of this project is to build a simple, working tool that shows the main cryptography ideas taught in Unit III of CSSF3025, and to connect those ideas to the cyber-law topics in Unit IV.

In plain terms, the tool should be able to:

- hide the contents of a file so that only the person with the right private key can open it (confidentiality);
- detect if even one byte of an encrypted or signed file has been changed (integrity);
- attach a signature that can be checked with a public key (authenticity, and the technical idea of non-repudiation).

The project is for coursework and local demonstration only. It is not a production vault, and it is not a legally valid electronic signature under the Information Technology Act, 2000. That distinction is explained in the cyber law section.

## 2. Problem statement

If you only use a password or a shared secret, two people who can check a file can also fake one. If you only use public-key encryption on a large file, it is slow and awkward, because RSA is not meant to encrypt large messages directly. And if you encrypt a file without any authentication, a changed file might decrypt into garbage without a clear “this was tampered with” failure.

The problem this project tries to solve, at lab scale, is:

> How can a student-built tool protect a file with modern, standard cryptography — hybrid encryption and a digital signature — in a way that is easy to demonstrate, including a live one-byte tamper test, and easy to explain against the CSSF3025 syllabus?

SecureVault answers that with a short Python command-line program and a guided two-tab web page, using the `cryptography` library rather than home-made algorithms. The tool is deliberately limited to key generation, encrypt/decrypt, and sign/verify, so a first-time user can follow one path without extra commands.

## 3. Design

### 3.1 The overall idea

The design splits the work the way real systems often do:

- **Symmetric cryptography** (AES-256-GCM) protects the file itself, because it is fast and also checks integrity.
- **Asymmetric cryptography** (RSA-2048) protects the AES key, and also creates signatures.
- **Hashing** (SHA-256) is used inside OAEP, PSS and the signature scheme. There is no standalone hash or HMAC command.

Key generation writes a password-protected private key (PEM) and a public key (PEM). Encryption produces one output file. Signing produces a separate `.sig` file.

### 3.2 Hybrid encryption and the SV01 file format

The encrypted file is a single blob with a short header, then the ciphertext. The project calls this format **SV01** (the first four bytes are the ASCII characters `SV01`).

```
+--------+------------------+-------------------+--------+--------------------+
| magic  | wrapped_key_len  | wrapped AES key   | nonce  | ciphertext || tag  |
| "SV01" | 2 bytes (uint16) | N bytes (RSA-OAEP)| 12 B   | rest (GCM output)  |
+--------+------------------+-------------------+--------+--------------------+
```

All multi-byte integers are big-endian.

What each field is for:

- **magic (`SV01`)** — tells the decrypt command that this is a SecureVault file, not a random blob.
- **wrapped_key_len** — how many bytes of RSA-wrapped AES key follow, so the parser can split the header from the rest.
- **wrapped AES key** — a fresh 32-byte AES-256 key, encrypted to the recipient’s RSA-2048 public key with OAEP (SHA-256). Only the matching private key can unwrap it.
- **nonce** — 12 random bytes for AES-GCM. A new nonce is generated for every file.
- **ciphertext || tag** — the AES-256-GCM output. The last 16 bytes are the GCM authentication tag.

The header (magic + length + wrapped key) is also passed to AES-GCM as **associated data** (AAD). That binds the header to the ciphertext. If someone swaps the wrapped key or changes the magic, decryption still fails the GCM check.

### 3.3 How encrypt and decrypt work

```
                    plaintext file
                          |
                          v
            generate random AES-256 key
            generate random 12-byte nonce
                     /         \
                    /           \
                   v             v
     wrap AES key with         AES-256-GCM
     recipient public key      encrypts the file
     (RSA-OAEP, SHA-256)       (header used as AAD)
                   \             /
                    \           /
                     v         v
                  one .sv file (SV01 format)

Decrypt is the reverse: private key unwraps the AES key,
GCM checks the tag and the header, then the plaintext is written out.
If either step fails, no plaintext file is written.
```

```mermaid
flowchart TD
  P[Plaintext file] --> K[Random AES-256 key and nonce]
  K --> W[Wrap AES key with RSA-OAEP]
  K --> E[AES-256-GCM encrypt file<br/>header is AAD]
  W --> F[SV01 file]
  E --> F
  F --> U[Unwrap AES key with RSA private key]
  U --> D[AES-GCM decrypt and check tag]
  D --> O[Recovered plaintext]
```

### 3.4 Signatures

Signing does not use the SV01 container. It signs the raw file bytes with **RSA-PSS and SHA-256**, and writes the signature as raw bytes to a `.sig` file. Anyone with the matching public key can verify it. If one byte of the file changes, verification fails.

SHA-256 is used inside this signature scheme, and also inside RSA-OAEP when the AES key is wrapped. That is the only role of the hash in the tool. Message authentication of the *ciphertext* is done by the AES-GCM tag, not by a separate HMAC command.

A signature is different from a shared-secret MAC. Anyone who can check a MAC can also create one. A verifier who only has the public key cannot forge the signature. That is why the project uses a digital signature for “who signed this.”

### 3.5 Why this design

- RSA is a poor way to encrypt a whole file: it is slow, and a 2048-bit key can only wrap a small message. Hybrid encryption is the usual fix.
- AES-GCM is an AEAD mode: it encrypts and authenticates. A flipped bit is rejected, instead of decrypting to silent garbage.
- OAEP and PSS are the modern RSA paddings used here for key wrapping and signatures. They are different schemes for different jobs.
- The private key is stored with a password (and file mode `0600` on Unix) so it is not left in the clear on disk.
- The user-facing surface is kept small: keygen, encrypt/decrypt, and sign/verify. Extra standalone commands were left out so the demo is easier to follow.

## 4. Implementation

The code is a small Python package under `securevault/`, with a command-line interface built on `argparse` and a FastAPI web page that calls the same helpers. All cryptography comes from the `cryptography` library (pinned to version 43.0.0 in `requirements.txt`). The project does not invent its own AES, RSA, hashing or padding.

### 4.1 Modules

| Module | Role |
| --- | --- |
| `securevault/crypto.py` | Key generation, loading PEM keys, hybrid encrypt/decrypt, and sign/verify. Custom `SecureVaultError` messages for wrong keys, bad passwords and tamper failures. |
| `securevault/cli.py` | The command-line interface: one subcommand for each operation, plus password handling (`--password`, `--password-file`, or a prompt). |
| `securevault/web.py` | FastAPI app: the same operations as HTTP endpoints (keygen, encrypt, decrypt, sign, verify). Uploads stay in memory and are capped at 1 MiB. |
| `securevault/static/index.html` | Guided two-tab page: Encrypt & Decrypt, and Sign & Verify. |
| `securevault/__main__.py` | Lets the user run `python -m securevault ...`. |
| `demo.sh` | End-to-end lab demo, including the one-byte tamper checks. |
| `tests/test_securevault.py` | Pytest checks for a round trip, tamper detection, a wrong key, a wrong password, and a truncated file. |
| `tests/test_web.py` | Pytest checks for the web endpoints, the lab banner, the upload cap, and the removal of old endpoints. |

### 4.2 Commands

All commands are run from the project root, with the virtual environment active.

**Generate a key pair**

```bash
python -m securevault keygen --priv keys/private.pem --pub keys/public.pem
```

The private key is written as a password-protected PKCS#8 PEM file. The public key is an ordinary PEM public key.

**Encrypt and decrypt**

```bash
python -m securevault encrypt --in note.txt --out note.txt.sv --pub keys/public.pem
python -m securevault decrypt --in note.txt.sv --out note.recovered.txt --priv keys/private.pem
```

**Sign and verify**

```bash
python -m securevault sign --in note.txt --sig note.txt.sig --priv keys/private.pem
python -m securevault verify --in note.txt --sig note.txt.sig --pub keys/public.pem
```

The full walk-through used in the results section is `./demo.sh`.

### 4.3 Web page

The same operations are also available in a browser. The page shows a banner: “Lab demo only. Don’t upload real secrets or real keys.” It is organised as two tabs: Encrypt & Decrypt, and Sign & Verify. A “Generate Demo Keys” button creates a throwaway RSA-2048 pair and keeps it in the tab, so the user does not have to paste PEM files unless they open the optional “Show / Upload Keys” panel.

The one-byte tamper checks stay on the command line (`demo.sh`), so the web page stays limited to encrypting, decrypting, signing and verifying a file.

Uploads and keys are held in memory for the request only. They are not written to disk on the server and are not logged.

## 5. Results

These lines are taken from the real captured output. Nothing here was typed by hand to look like a successful run.

### 5.1 Demo (`demo_output.txt`)

The demo generated a password-protected RSA-2048 key pair, encrypted and decrypted a sample file, signed and verified it, then flipped one byte in the ciphertext and one byte in the signed file.

Key generation:

```
=== 1. Generate an RSA-2048 key pair ===
Wrote password-protected private key: /workspace/cs_project/securevault/demo_work/keys/private.pem
Wrote public key:                     /workspace/cs_project/securevault/demo_work/keys/public.pem
```

Hybrid encrypt, then decrypt. The recovered file matched the original:

```
=== 3. Encrypt, then decrypt (AES-256-GCM + RSA-OAEP) ===
Encrypted /workspace/cs_project/securevault/demo_work/message.txt -> /workspace/cs_project/securevault/demo_work/message.txt.sv
Decrypted /workspace/cs_project/securevault/demo_work/message.txt.sv -> /workspace/cs_project/securevault/demo_work/message.decrypted.txt
DECRYPT OK: recovered plaintext matches the original file.
```

Signature success on the unchanged file:

```
=== 4. Sign and verify (RSA-PSS + SHA-256) ===
Wrote signature: /workspace/cs_project/securevault/demo_work/message.txt.sig
OK: signature is valid for /workspace/cs_project/securevault/demo_work/message.txt
```

One bit flipped in the encrypted file. Decrypt refused to write an output file:

```
=== 5. Tamper demo: flip one byte in the encrypted file ===
Flipped 1 bit at offset 396 (file is 416 bytes).
error: Decryption failed. The file may have been tampered with, or it was encrypted with a different key.
TAMPER DETECTED: decrypt refused the modified ciphertext (AES-GCM tag mismatch).
```

One bit flipped in the signed file. Verification failed:

```
=== 6. Tamper demo: flip one byte in the signed file ===
Flipped 1 bit at offset 10 of the signed file.
error: Signature verification failed. The file may have been changed, or it was signed with a different key.
TAMPER DETECTED: signature verification failed after a one-byte change.
```

The demo finished with:

```
Demo complete. Encryption, signatures and tamper checks all behaved as expected.
```

### 5.2 Tests (`test_output.txt` and `test_output_web.txt`)

The command-line tests (`test_output.txt`):

```
============================= test session starts ==============================
platform linux -- Python 3.13.5, pytest-8.3.4, pluggy-1.7.0 -- /workspace/cs_project/securevault/.venv/bin/python
cachedir: .pytest_cache
rootdir: /workspace/cs_project/securevault
configfile: pyproject.toml
plugins: anyio-4.16.0
collecting ... collected 8 items

tests/test_securevault.py::test_encrypt_decrypt_roundtrip PASSED         [ 12%]
tests/test_securevault.py::test_tamper_detection_on_ciphertext PASSED    [ 25%]
tests/test_securevault.py::test_wrong_key_cannot_decrypt PASSED          [ 37%]
tests/test_securevault.py::test_sign_verify_roundtrip PASSED             [ 50%]
tests/test_securevault.py::test_tamper_detection_on_signed_file PASSED   [ 62%]
tests/test_securevault.py::test_wrong_key_cannot_verify PASSED           [ 75%]
tests/test_securevault.py::test_wrong_password_rejected PASSED           [ 87%]
tests/test_securevault.py::test_truncated_sv01_file_rejected PASSED      [100%]

============================== 8 passed in 0.71s ===============================
```

All eight command-line tests passed. They cover a successful encrypt/decrypt round trip, tamper detection on ciphertext and on a signed file, decryption with the wrong private key, verification with the wrong public key, rejection of a wrong private-key password, and rejection of a truncated SV01 file.

The full suite, including the web tests (`test_output_web.txt`), collected 20 items and finished with:

```
======================== 20 passed, 1 warning in 1.62s =========================
```

The one warning is a Starlette/httpx deprecation notice from the test client. It is not a test failure. The web tests cover the lab banner and two-tab page, health and keygen, encrypt/decrypt and sign/verify, tamper detection, a wrong password, a wrong key, the 1 MB upload cap, and checks that `/api/hash` and `/api/tamper-demo` are no longer present (both return 404).

### 5.3 Web demo (`web_demo_output.txt`)

The same behaviour was also checked with real HTTP requests against a local `uvicorn` server on `127.0.0.1:8765`. The page loaded with the lab-only banner and the two tabs (Encrypt & Decrypt, Sign & Verify). Encrypt produced a 416-byte SV01 file; decrypt recovered the original note; flipping one bit at offset 396 made decrypt return HTTP 400 with “The file may have been tampered with”; sign wrote a 256-byte signature; verify returned `{"valid":true,"message":"Signature is valid."}`; a one-byte change in the signed file made verify return `valid: false`. Requests to the removed `/api/hash` and `/api/tamper-demo` endpoints both returned HTTP 404.

## 6. Mapping to the syllabus and course outcomes

The CSSF3025 syllabus is organised into four units, and three course outcomes:

- **CO1** — Discuss the fundamentals of Cyber Security.
- **CO2** — Analyze the various types of vulnerabilities, attacks and cryptography concept.
- **CO3** — Apply the various approaches for information security audit and analyze the Physical and Network Security threats.

This project is strongest on Unit III and CO2. Unit IV is covered by the legal discussion below. CO3 is only lightly touched, and that is stated honestly in the table and in the limitations.

| Part of the project | Syllabus unit | Course outcome | Why it maps that way |
| --- | --- | --- | --- |
| Need for confidentiality, integrity, authenticity and non-repudiation; not inventing your own crypto | Unit I (need for cyber security) and Unit III (introduction to cryptography) | CO1 | These are basic security goals, not just algorithms. |
| AES-256-GCM for the file | Unit III — Symmetric key Cryptography | CO2 | A shared (session) key encrypts and authenticates the file. |
| RSA-2048 key pair, OAEP key wrap | Unit III — Asymmetric key Cryptography | CO2 | The AES key is protected with a public/private key pair. |
| AES-GCM authentication tag | Unit III — Message Authentication | CO2 | GCM authenticates the ciphertext and the SV01 header (bound as associated data). A flipped bit is rejected. The project does not include a standalone HMAC command; this GCM tag is the integrity check shown for the encrypted file. |
| RSA-PSS + SHA-256 sign and verify | Unit III — Digital Signatures | CO2 | Private key signs, public key verifies. The command-line demo shows a one-byte change being rejected. |
| Hybrid SV01 format; “applications” story of why tools combine AES and RSA | Unit III — Applications of Cryptography | CO2 | This is the pattern used in many real systems: symmetric crypto for data, asymmetric crypto for keys. |
| One-byte tamper test; tests that refuse a wrong key | Unit III, and a small link to “attacks” in CO2 | CO2 | The demo is a controlled integrity attack on the file, and the tool detects it. |
| Checking whether a file still verifies or decrypts | A small, honest link to Unit II / CO3 “audit” | CO3 (light) | This is only a file-integrity check, not a full security audit, and not a network IDS. It does not cover physical or network threats in any real way. |
| Password-protecting the private key, and file mode `0600` | Unit III, plus the legal duty of care discussed under section 42 | CO1 / CO2 | The key has to stay under the owner’s control. |
| IT Act discussion (authentication, legal recognition, selected offences) | Unit IV — Cyber Law-Basics (IT Act 2000 and the 2008 amendment) | CO1, and CO2 where the offences describe harmful acts | The law section is a reading of the official Act, not a new software feature. |
| Ethical use and responsible disclosure | Unit IV — Cyber Security Awareness Tips | CO1 | The tool is for a lab, on files you are allowed to use. |

## 7. Cyber law (Unit IV)

This section is about Indian law, not about claiming that SecureVault itself has legal effect. Every section number below was checked against the official updated text of the Information Technology Act, 2000 on India Code, and against the original 2000 Act hosted by the Ministry of Electronics and Information Technology (MeitY). The 2008 amendment was checked from a Gazette of India copy of the Information Technology (Amendment) Act, 2008. The URLs are listed at the end of this section.

Two points should be said up front:

1. In the Act, a **“subscriber”** is a person in whose name an electronic signature certificate is issued. A **“digital signature”** is authentication of an electronic record by a subscriber in accordance with section 3. SecureVault is a lab program. It does not issue certificates, and a signature it creates is **not** a legally recognised electronic signature just because it uses RSA and SHA-256.
2. Section 5 gives legal recognition only when an electronic signature is affixed **“in such manner as may be prescribed by the Central Government.”** This project does not follow that prescribed manner (for example, a Digital Signature Certificate from a licensed Certifying Authority).

### 7.1 Section 3 — authentication of electronic records

Section 3 is still the basic rule for a **digital signature** under the Act. A subscriber may authenticate an electronic record by affixing a digital signature. That authentication is to be done with an **asymmetric crypto system** and a **hash function**, which “envelop and transform the initial electronic record into another electronic record.”

The section also explains, in law, what a hash function is meant to do: the same record should give the same hash every time; it should be computationally infeasible to rebuild the original record from the hash; and it should be computationally infeasible for two different records to give the same hash.

Anyone can verify the record with the subscriber’s **public key**. The private key and public key are unique to the subscriber and form a functioning key pair.

This is the same *shape* as SecureVault’s sign/verify command (hash the file, sign with a private key, verify with a public key). The similarity is technical only. In the Act, the keys belong to a subscriber with a certificate. In this project, they are just PEM files created on a lab machine.

### 7.2 The 2008 amendment and “electronic signature”

The original Act, as published in 2000 and still presented in MeitY’s copy of that original text, headed Chapter II **“DIGITAL SIGNATURE.”** There was no section 3A, and the phrase “electronic signature” was not the main legal term.

Parliament later passed the **Information Technology (Amendment) Act, 2008**. It is Act No. 10 of 2009. It received the President’s assent on 5 February 2009. Among other things, that amendment:

- substituted the words **“electronic signature”** for **“digital signature”** in a listed set of places, including section 5 and its heading;
- changed the Chapter II heading to **“DIGITAL SIGNATURE AND ELECTRONIC SIGNATURE”**;
- inserted **section 3A** (electronic signature);
- inserted a definition of **“electronic signature”** in section 2(1)(ta);
- inserted several new offence provisions, including **sections 66C and 72A**.

The official updated Act on India Code records these changes as having been made by Act 10 of 2009, **with effect from 27 October 2009**. This report does not cite a Gazette notification number for that commencement date, because that notification was not fetched and read as a separate document. The date is taken from the footnotes in the official updated Act.

**Section 2(1)(ta)** defines “electronic signature” as authentication of any electronic record by a subscriber by means of the electronic technique specified in the **Second Schedule**, and it **includes digital signature**. So “electronic signature” is the wider term; a digital signature is one kind of electronic signature.

**Section 3A** says that, notwithstanding section 3, a subscriber may also authenticate a record by an electronic signature or electronic authentication technique that is considered reliable **and** is specified in the Second Schedule. Reliability, in that section, includes these ideas: the signature-creation data is linked to the signatory and to no other person; it was under the signatory’s control at the time of signing; any later change to the signature is detectable; and any later change to the signed information is detectable.

SecureVault can demonstrate that last point (a changed file fails verification). It is still **not** a section 3A electronic signature, because this lab method is not listed in the Second Schedule.

### 7.3 Sections 4 and 5 — legal recognition

**Section 4** gives legal recognition to **electronic records**: where the law requires writing or a typed or printed form, that requirement can be met if the information is in electronic form and is accessible for later reference.

**Section 5** gives legal recognition to **electronic signatures**: where the law requires a signature, that requirement can be met if the information is authenticated by an electronic signature affixed in the manner prescribed by the Central Government.

This is the important Unit IV point for the viva. The law *does* recognise electronic (and, as a subset, digital) signatures — but only in the prescribed legal system, not every RSA signature a student program can produce.

### 7.4 Offences and civil liability that are relevant here

These sections do not “power” the tool. They describe legal consequences for certain harmful acts. The project discusses them because Unit IV covers cyber offences, and because they explain *why* keys, passwords and other people’s files have to be handled carefully.

**Section 43** is civil, not a criminal offence by itself. If a person, without permission of the owner or the person in charge, does listed acts to a computer, computer system, computer network or (after the 2008 amendment) computer resource — including unauthorised access, copying data, introducing a contaminant or virus, causing damage or disruption, denying access, or destroying, deleting or altering information in a computer resource — that person is liable to pay **damages by way of compensation** to the person affected. The current official text does not state a fixed rupee cap in section 43 itself.

The one-byte “tamper” in the demo is a lab illustration of altering a file. Doing that to someone else’s computer resource without permission is the kind of act section 43 is concerned with. The demo was run only on a sample file created for this project.

**Section 66** is the criminal counterpart. If a person **dishonestly or fraudulently** does any act referred to in section 43, the punishment may extend to **imprisonment for up to three years, or a fine of up to five lakh rupees, or both**. “Dishonestly” and “fraudulently” take their meaning from sections 24 and 25 of the Indian Penal Code (the Act says this; those IPC sections were not separately fetched for this report).

**Section 66C** (inserted by the 2008 amendment) is titled **“Punishment for identity theft.”** If a person, fraudulently or dishonestly, makes use of the electronic signature, password, or any other unique identification feature of any other person, the punishment may extend to **imprisonment for up to three years and a fine of up to one lakh rupees**. This is the clearest legal reason, in this project, for not sharing a private-key password and for not using someone else’s key.

**Section 72A** (also inserted by the 2008 amendment) punishes a person, including an intermediary, who, while providing services under a lawful contract, has obtained material containing **personal information** about another person and then discloses it, without that person’s consent or in breach of the contract, intending to cause — or knowing that they are likely to cause — wrongful loss or wrongful gain. The punishment may extend to **imprisonment for up to three years, or a fine of up to five lakh rupees, or both**.

Section 72A is about that disclosure, not about encryption as such. It would matter if, for example, a service provider leaked a customer’s files. Encrypting those files is one technical way to reduce the harm if a copy is taken, but the section punishes the disclosure itself. This lab tool is not a commercial service and was not used on other people’s personal data.

A related, narrower provision is **section 42**, which is a duty of a **subscriber**: they must take reasonable care to retain control of the private key that matches the public key in their Digital Signature Certificate, and must tell the Certifying Authority without delay if that key is compromised. This project’s users are not subscribers under the Act, but the same practical idea is why the private key is password-protected and why the demo key is not treated as a real identity key.

### 7.5 Ethical use and responsible disclosure

This tool is for learning. It should be used only on files and machines the user is allowed to use, which in this project means a local lab folder and a sample text file created for the demo.

It should not be used to hide evidence, to read other people’s files, or to lock someone else’s data. Encrypting a file you do not have the right to possess does not make that act lawful.

If, in some later exercise, a student found a real security problem in someone else’s system, the right approach is responsible disclosure: tell the owner or the vendor privately, give them time to fix it, and do not publish a working exploit or use the weakness to go further into the system. This project did not probe any live service and did not do that kind of testing.

Private keys and demo passwords should stay on the lab machine. A public key can be shared. That split is the whole point of asymmetric cryptography, and it also matches the common-sense reading of section 66C: do not use someone else’s password or signing key.

### 7.6 Sources actually fetched and read

- Official updated text of the Information Technology Act, 2000 (Act 21 of 2000, as updated), India Code PDF, used for the current wording of sections 2, 3, 3A, 4, 5, 42, 43, 66, 66C and 72A, and for the footnotes that record changes by Act 10 of 2009 with effect from 27 October 2009:  
  [https://www.indiacode.nic.in/bitstream/123456789/13116/1/it_act_2000_updated.pdf](https://www.indiacode.nic.in/bitstream/123456789/13116/1/it_act_2000_updated.pdf)
- Original Information Technology Act, 2000, as hosted by MeitY (Chapter II still headed “DIGITAL SIGNATURE”; used to confirm the pre-amendment language):  
  [https://www.meity.gov.in/static/uploads/2024/02/itbill2000.pdf](https://www.meity.gov.in/static/uploads/2024/02/itbill2000.pdf)
- Gazette of India Extraordinary copy of the Information Technology (Amendment) Act, 2008 (Act No. 10 of 2009, President’s assent 5 February 2009), fetched from the Department of Information Technology, Puducherry, after the India Code bitstream for the same Act did not complete in time. Used to confirm the short title, the substitution of “electronic signature,” and the insertion of sections 3A, 66C and 72A:  
  [https://dit.py.gov.in/sites/default/files/itamendmentact2008.pdf](https://dit.py.gov.in/sites/default/files/itamendmentact2008.pdf)

The India Code URL for that amendment Act (attempted, but not successfully downloaded here) is  
[https://www.indiacode.nic.in/bitstream/123456789/15386/1/it_amendment_act2008.pdf](https://www.indiacode.nic.in/bitstream/123456789/15386/1/it_amendment_act2008.pdf).

## 8. Limitations and future work

**Limitations**

- The signatures are a technical demonstration only. They are not legal electronic signatures under sections 3, 3A or 5.
- There is no Public Key Infrastructure. The tool cannot prove that a public key really belongs to a named person. If an attacker swaps the public key, the cryptography can still “work” for the wrong person.
- Whole files are read into memory, so very large files are not handled in a streaming way.
- Passing `--password` on the command line is convenient for a lab script, but a password can show up in the process list. A prompt or a password file is better.
- CO3 (audit methods, physical security, network threats) is not really implemented. The tamper check is only a file-integrity demo.
- RSA-2048 and AES-256-GCM are standard choices for a lab today, but this is not a post-quantum design, and it has not been reviewed as a production product.
- There is no key recovery. If the password is lost, the private key — and any files encrypted to it — cannot be opened by the tool.

**Future work**

- Further improvements to the guided web page (for example, a clearer explanation of each step during the viva).
- A public-key fingerprint that two people can check out of band, which is a first step towards the identity problem above.
- Streaming or chunked encryption for large files.
- Optional support for more than one recipient (wrap the same AES key to several public keys).
- If the course later requires a link to the legal system, a discussion or demo of a licensed Digital Signature Certificate / eSign flow — without pretending that this lab code replaces it.

## 9. References

**Law and official texts** (fetched and read for this report; full URLs are in section 7.6):

- The Information Technology Act, 2000 (Act 21 of 2000), official updated text, India Code.
- The Information Technology Act, 2000, original text, Ministry of Electronics and Information Technology (MeitY).
- The Information Technology (Amendment) Act, 2008 (Act 10 of 2009), Gazette of India copy.

**Course books** (listed in the CSSF3025 syllabus; cited only by title, author and publisher, because specific pages were not checked for this report):

- Nina Godbole, *Information System Security*, Wiley.
- V.K. Pachghare, *Cryptography and Information Security*, PHI Learning.

No other books or papers are cited, because they were not used as sources here.
