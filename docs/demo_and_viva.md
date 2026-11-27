# SecureVault: demo script and viva notes

Course: CSSF3025 Cyber Security, UPES

This note is for the live demonstration and the viva. The commands assume you are in the project folder, with the virtual environment already set up. If the environment is not set up yet, do this first:

```bash
cd /workspace/cs_project/securevault
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On a later run, you only need:

```bash
cd /workspace/cs_project/securevault
source .venv/bin/activate
```

The numbers quoted below (hashes, file sizes, test times) come from a real run saved in `demo_output.txt` and `test_output.txt`. If you generate a new key or change the sample file, the hashes and ciphertext length will change, and that is expected. What must stay the same is the *behaviour*: decrypt of a good file works, a flipped bit is rejected, and the tests pass.

---

## Part A — Step-by-step demo

You can either run `./demo.sh` in one go, or walk through the same steps by hand so you can talk over them. The hand-walk is better for a viva, because you can pause. The script is better if you want the same wording as the report.

### Before you start

**Say:** “This is SecureVault, a small Python tool for the CSSF3025 project. It does three jobs: it encrypts a file with hybrid encryption, it signs a file, and it can hash a file or compute an HMAC. I will also flip one byte and show that decrypt and verify both fail.”

**They should see:** the project folder, and `python -m securevault --help` listing `keygen`, `encrypt`, `decrypt`, `sign`, `verify` and `hash`.

```bash
python -m securevault --help
```

### Step 1 — Generate an RSA-2048 key pair

**Say:** “First I make a key pair. RSA-2048 is asymmetric cryptography: the private key stays with me and is locked with a password. The public key can be shared. This is Unit III, asymmetric key cryptography.”

```bash
python -m securevault keygen \
  --priv demo_work/keys/private.pem \
  --pub  demo_work/keys/public.pem \
  --password 'lab-demo-password'
```

If you are running `./demo.sh`, it does this for you and writes the keys under `demo_work/keys/`.

**They should see:**

```
Wrote password-protected private key: .../demo_work/keys/private.pem
Wrote public key:                     .../demo_work/keys/public.pem
```

If there is time, open the private key in a text editor or with `head`. The first line should be `-----BEGIN ENCRYPTED PRIVATE KEY-----`. That is the password protection you can point to.

### Step 2 — Show the sample file

**Say:** “This is an ordinary text file. I am not using anyone else’s data. The whole demo stays on this lab file.”

```bash
cat demo_work/message.txt
```

**They should see** the two-line sample (this is the file `demo.sh` writes):

```
This is a confidential lab note for CSSF3025 SecureVault.
If even one byte changes, the signature or the GCM tag should fail.
```

### Step 3 — SHA-256 and HMAC-SHA256

**Say:** “SHA-256 is a hash: a fingerprint of the file. Anyone can compute it, so a hash alone does not prove who wrote the file. HMAC-SHA256 is a message authentication code. It needs a shared secret, so it can detect a change and also show that the sender knew the secret. Still, anyone who has that secret can also create a valid HMAC. That is why HMAC is not the same thing as a digital signature.”

```bash
python -m securevault hash --in demo_work/message.txt --hmac-key 'lab-hmac-secret'
```

**They should see** (from the captured demo run; a new file would differ):

```
SHA-256(.../message.txt) = 2129377bffd9c3861eeccf650a4a1fec173fa3616b95ca19e62bb7bfa8dca831
HMAC-SHA256(.../message.txt) = c00f92db16ea44293c97659228bfc7cef9629bda38b98d1c7ab35ecd76ba33df
```

Ask the audience to notice that the two values are different, which they should be.

### Step 4 — Encrypt and decrypt (hybrid encryption)

**Say:** “Now I encrypt the file. This is hybrid encryption. The file itself is encrypted with AES-256-GCM, which is symmetric cryptography. The AES key is a fresh random key, and that small key is wrapped with the recipient’s RSA public key, using OAEP. Everything goes into one `.sv` file, which starts with the header `SV01`. AES-GCM also produces an authentication tag, so a changed ciphertext will not quietly decrypt.”

```bash
python -m securevault encrypt \
  --in  demo_work/message.txt \
  --out demo_work/message.txt.sv \
  --pub demo_work/keys/public.pem

python -m securevault decrypt \
  --in   demo_work/message.txt.sv \
  --out  demo_work/message.decrypted.txt \
  --priv demo_work/keys/private.pem \
  --password 'lab-demo-password'

cmp demo_work/message.txt demo_work/message.decrypted.txt && echo "DECRYPT OK"
```

**They should see:**

```
Encrypted .../message.txt -> .../message.txt.sv
Decrypted .../message.txt.sv -> .../message.decrypted.txt
DECRYPT OK: recovered plaintext matches the original file.
```

(If you use `cmp` by hand, you will just see `DECRYPT OK`. The longer sentence is what `demo.sh` prints.)

Optional extra, if asked “is the `.sv` file really different?”:

```bash
wc -c demo_work/message.txt demo_work/message.txt.sv
xxd demo_work/message.txt.sv | head
```

The captured demo had a 416-byte `.sv` file. The first four bytes should be `SV01`.

### Step 5 — Sign and verify

**Say:** “Next I sign the original file with RSA-PSS and SHA-256. The private key makes the signature. Anyone with the public key can verify it. If verification succeeds, two things are true at once: the file has not been changed, and it was signed by the holder of the matching private key. That is the technical idea of a digital signature in Unit III.”

```bash
python -m securevault sign \
  --in   demo_work/message.txt \
  --sig  demo_work/message.txt.sig \
  --priv demo_work/keys/private.pem \
  --password 'lab-demo-password'

python -m securevault verify \
  --in  demo_work/message.txt \
  --sig demo_work/message.txt.sig \
  --pub demo_work/keys/public.pem
```

**They should see:**

```
Wrote signature: .../message.txt.sig
OK: signature is valid for .../message.txt
```

### Step 6 — Tamper with the encrypted file

**Say:** “I will now flip a single bit in the ciphertext, near the end of the `.sv` file, and try to decrypt it again. AES-GCM should refuse. This is message authentication working on the ciphertext.”

If you are not using `demo.sh`, you can flip a byte with a short Python snippet, as the demo does, then run decrypt. The captured run flipped one bit at offset 396 in a 416-byte file.

**They should see:**

```
Flipped 1 bit at offset 396 (file is 416 bytes).
error: Decryption failed. The file may have been tampered with, or it was encrypted with a different key.
TAMPER DETECTED: decrypt refused the modified ciphertext (AES-GCM tag mismatch).
```

Point out that no recovered plaintext file is written for the tampered input. The tool fails closed.

### Step 7 — Tamper with the signed file

**Say:** “Same idea for the signature. I flip one byte of the signed text and verify it with the original signature. The hash will change, and RSA-PSS verification will fail.”

**They should see** a new SHA-256, then a verify error. From the captured run:

```
Flipped 1 bit at offset 10 of the signed file.
SHA-256 of the tampered file (compare with step 3):
SHA-256(.../message.tampered.txt) = 3394abcd917af8e6c16b06e42ed6a6901da8bfd6efe1a07c40e2f4b6de64c33d
error: Signature verification failed. The file may have been changed, or it was signed with a different key.
TAMPER DETECTED: signature verification failed after a one-byte change.
```

Compare this hash with the original `2129377b...` from Step 3. They are different, which is the whole point of a hash function.

### Step 8 — Tests, if there is time

**Say:** “The same behaviour is also checked automatically: a round trip, tamper detection, and a wrong key.”

```bash
python -m pytest -v
```

**They should see** eight tests passing, including:

```
tests/test_securevault.py::test_encrypt_decrypt_roundtrip PASSED
tests/test_securevault.py::test_tamper_detection_on_ciphertext PASSED
tests/test_securevault.py::test_wrong_key_cannot_decrypt PASSED
...
============================== 8 passed in 0.71s ===============================
```

The `0.71s` figure is from the captured run. A new run may take a slightly different time.

### Close the demo

**Say:** “So the tool does what I claimed: a file can be encrypted and opened again, a signature can be checked, and one changed byte is caught. This is a lab demonstration of Unit III. It is not a legally valid electronic signature under the IT Act, 2000, because it is not issued through the prescribed legal process. I can talk about that if you want.”

---

## Part B — Likely viva questions

Short answers, in plain language. If a question goes into the IT Act, stay with the sections that were actually checked in the project report.

### 1. Why did you use hybrid encryption? Why not encrypt the whole file with RSA?

RSA is not a good way to encrypt a large file. It is slow, and a 2048-bit RSA key can only wrap a small message. AES is fast and is built for bulk data. The usual design is: pick a random AES key, encrypt the file with AES, and encrypt that short AES key with the recipient’s RSA public key. That is hybrid encryption. The `.sv` file holds both parts, so the recipient only needs their private key to open it.

### 2. What does AES-GCM give you that ordinary encryption might not?

GCM is an AEAD mode: it encrypts and authenticates. As well as the ciphertext, it produces a tag. If someone flips a bit, or changes the header that we bound in as associated data, decryption fails the tag check and the tool refuses to write a file. With a mode that only encrypts, a changed file might just decrypt to garbage, and you might not notice.

### 3. What is the SV01 format?

It is the layout of the encrypted file. The first four bytes are `SV01`. Then a 2-byte length, then the RSA-wrapped AES key, then a 12-byte nonce, then the AES-GCM ciphertext and tag. The header is also used as GCM associated data, so swapping the wrapped key is detected.

### 4. What is the difference between OAEP and PSS? Why not use the same padding for both?

Both are modern RSA padding schemes, but they are for different jobs. This project uses **OAEP** when it wraps (encrypts) the AES key, and **PSS** when it signs a file. They are not interchangeable. Older PKCS#1 v1.5 padding has known weaknesses in some settings, so OAEP and PSS are the usual recommended choices today.

### 5. What is the difference between a hash, an HMAC, and a digital signature?

- A **hash** (SHA-256 here) is a fingerprint. Anyone can compute it. If the file changes, the hash changes. It does not, by itself, prove who produced the file.
- An **HMAC** needs a shared secret. It detects change and shows that the sender knew the secret. Anyone who has that secret can also create a valid HMAC, so it does not give non-repudiation.
- A **digital signature** is made with a private key and checked with a public key. The verifier cannot forge the signature without the private key. That is the extra property.

### 6. Why do you password-protect the private key?

Because the private key is the secret that can unwrap files and create signatures. If it sits on disk in the clear, anyone who can read the file can impersonate the owner. The PEM file is encrypted with a password, and on Unix the file mode is set to `0600`. In the IT Act, a legal “subscriber” also has a duty under section 42 to take reasonable care of their private key. We are not legal subscribers, but the same practical idea applies. Section 66C also punishes dishonest use of someone else’s electronic signature or password.

### 7. What happens if you decrypt with the wrong private key?

The RSA-OAEP unwrap of the AES key fails, and the tool reports that it could not unwrap the key. That is usually the wrong private key, or a corrupt header. The pytest output includes `test_wrong_key_cannot_decrypt`, which passed.

### 8. Why SHA-256, and why do the two hashes in the demo differ after you flip one byte?

SHA-256 is a standard 256-bit hash. It is used on its own in the `hash` command, and also inside HMAC, OAEP, PSS and the signature. In the captured demo, the original file hashed to `2129377b...` and the tampered file hashed to `3394abcd...`. A one-byte change produced a completely different digest. That is what you want from a hash.

### 9. Is this signature a legally valid electronic signature under the IT Act, 2000?

No. The tool shows the *technical* idea: an asymmetric key pair and a hash function, which is also how section 3 describes a digital signature. But in the Act, a digital signature belongs to a **subscriber** (a person who has an electronic signature certificate), and section 5 only gives legal recognition when the electronic signature is affixed **in the manner prescribed by the Central Government**. This lab program does not issue certificates and does not follow that prescribed process. It would be wrong to use it as a legally binding signature.

### 10. What did the 2008 amendment change, in the part that matters to this project?

The Information Technology (Amendment) Act, 2008 (Act 10 of 2009, President’s assent on 5 February 2009) widened the law from “digital signature” to the broader term **“electronic signature.”** It changed the heading of Chapter II, inserted section 3A, and added a definition in section 2(1)(ta): an electronic signature is a technique specified in the Second Schedule, and it includes a digital signature. It also inserted offences such as section 66C (identity theft) and section 72A (disclosure of personal information in breach of a lawful contract). The official updated Act records these changes as taking effect from 27 October 2009.

### 11. How do sections 43 and 66 differ?

Section 43 is civil: if someone does listed unauthorised acts to a computer or computer resource — including accessing it without permission, copying data, or altering information — they can be made to pay compensation. Section 66 is criminal: if those same kinds of act are done **dishonestly or fraudulently**, the punishment may extend to three years’ imprisonment, or a fine of up to five lakh rupees, or both. The demo’s one-byte change is a lab illustration on our own sample file, not an attack on someone else’s system.

### 12. Why is section 66C relevant to a key and a password?

Section 66C punishes a person who, fraudulently or dishonestly, uses another person’s electronic signature, password, or other unique identification feature. The punishment may extend to three years’ imprisonment and a fine of up to one lakh rupees. That is a legal reason not to borrow or steal a private key or its password, and a reason to keep your own key under your control.

### 13. If AES is faster and already authenticates the file, why do you still need a signature?

AES-GCM (and HMAC) answer “has this been changed, and, for HMAC, did the sender know the shared secret?” A signature answers a different question: “was this signed with that private key?” You can give a public key to many people, but only the holder of the private key should be able to sign. That is why signatures are the Unit III topic that connects to non-repudiation, and why the IT Act’s model of a digital signature is based on a key pair, not on a shared HMAC secret.

### 14. Why did you use the `cryptography` library instead of writing AES or RSA yourself?

Because it is easy to get cryptography wrong, and the syllabus is about understanding the ideas, not inventing new algorithms. The `cryptography` library is a maintained implementation of standard schemes. The project’s job is to put those schemes together correctly (hybrid encryption, the SV01 layout, PSS signatures) and to demonstrate them clearly.

### 15. What are the main limitations if someone asked you to use this in real life?

It does not bind a key to a real identity, so you cannot be sure a public key belongs to the person you think it does. The signatures have no legal standing under section 5. Whole files are loaded into memory. A password passed on the command line can leak. And if the password is lost, the private key cannot be recovered. For a real legal signature you would need the prescribed electronic signature process, including a certificate from a licensed Certifying Authority. For a real product you would also need key management, identity checks, and a proper review.
