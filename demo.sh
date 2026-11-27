#!/usr/bin/env bash
# End-to-end SecureVault lab demo, including a one-byte tamper check.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

DEMO_DIR="$ROOT/demo_work"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR/keys"

PASSWORD="lab-demo-password"
HMAC_KEY="lab-hmac-secret"

echo "============================================================"
echo "SecureVault demo  (CSSF3025 Cyber Security, UPES)"
echo "============================================================"
echo

echo "=== 1. Generate an RSA-2048 key pair ==="
"$PY" -m securevault keygen \
  --priv "$DEMO_DIR/keys/private.pem" \
  --pub  "$DEMO_DIR/keys/public.pem" \
  --password "$PASSWORD"
echo

echo "=== 2. Create a sample file ==="
cat > "$DEMO_DIR/message.txt" << 'END_SAMPLE'
This is a confidential lab note for CSSF3025 SecureVault.
If even one byte changes, the signature or the GCM tag should fail.
END_SAMPLE
echo "Wrote $DEMO_DIR/message.txt"
echo "----- file contents -----"
cat "$DEMO_DIR/message.txt"
echo "-------------------------"
echo

echo "=== 3. SHA-256 and HMAC-SHA256 ==="
"$PY" -m securevault hash --in "$DEMO_DIR/message.txt" --hmac-key "$HMAC_KEY"
echo

echo "=== 4. Encrypt, then decrypt (AES-256-GCM + RSA-OAEP) ==="
"$PY" -m securevault encrypt \
  --in  "$DEMO_DIR/message.txt" \
  --out "$DEMO_DIR/message.txt.sv" \
  --pub "$DEMO_DIR/keys/public.pem"

"$PY" -m securevault decrypt \
  --in   "$DEMO_DIR/message.txt.sv" \
  --out  "$DEMO_DIR/message.decrypted.txt" \
  --priv "$DEMO_DIR/keys/private.pem" \
  --password "$PASSWORD"

if cmp -s "$DEMO_DIR/message.txt" "$DEMO_DIR/message.decrypted.txt"; then
  echo "DECRYPT OK: recovered plaintext matches the original file."
else
  echo "ERROR: decrypted file does not match the original."
  exit 1
fi
echo

echo "=== 5. Sign and verify (RSA-PSS + SHA-256) ==="
"$PY" -m securevault sign \
  --in   "$DEMO_DIR/message.txt" \
  --sig  "$DEMO_DIR/message.txt.sig" \
  --priv "$DEMO_DIR/keys/private.pem" \
  --password "$PASSWORD"

"$PY" -m securevault verify \
  --in  "$DEMO_DIR/message.txt" \
  --sig "$DEMO_DIR/message.txt.sig" \
  --pub "$DEMO_DIR/keys/public.pem"
echo

echo "=== 6. Tamper demo: flip one byte in the encrypted file ==="
"$PY" - "$DEMO_DIR/message.txt.sv" "$DEMO_DIR/message.txt.sv.tampered" << 'END_FLIP_ENC'
import sys
from pathlib import Path
src = Path(sys.argv[1])
dst = Path(sys.argv[2])
data = bytearray(src.read_bytes())
offset = len(data) - 20
data[offset] ^= 0x01
dst.write_bytes(data)
print(f"Flipped 1 bit at offset {offset} (file is {len(data)} bytes).")
END_FLIP_ENC

set +e
"$PY" -m securevault decrypt \
  --in   "$DEMO_DIR/message.txt.sv.tampered" \
  --out  "$DEMO_DIR/should_not_exist.txt" \
  --priv "$DEMO_DIR/keys/private.pem" \
  --password "$PASSWORD"
dec_status=$?
set -e

if [[ "$dec_status" -ne 0 && ! -e "$DEMO_DIR/should_not_exist.txt" ]]; then
  echo "TAMPER DETECTED: decrypt refused the modified ciphertext (AES-GCM tag mismatch)."
else
  echo "ERROR: tampered ciphertext was accepted."
  exit 1
fi
echo

echo "=== 7. Tamper demo: flip one byte in the signed file ==="
cp "$DEMO_DIR/message.txt" "$DEMO_DIR/message.tampered.txt"
"$PY" - "$DEMO_DIR/message.tampered.txt" << 'END_FLIP_TXT'
import sys
from pathlib import Path
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[10] ^= 0x01
path.write_bytes(data)
print("Flipped 1 bit at offset 10 of the signed file.")
END_FLIP_TXT

echo "SHA-256 of the tampered file (compare with step 3):"
"$PY" -m securevault hash --in "$DEMO_DIR/message.tampered.txt"

set +e
"$PY" -m securevault verify \
  --in  "$DEMO_DIR/message.tampered.txt" \
  --sig "$DEMO_DIR/message.txt.sig" \
  --pub "$DEMO_DIR/keys/public.pem"
ver_status=$?
set -e

if [[ "$ver_status" -ne 0 ]]; then
  echo "TAMPER DETECTED: signature verification failed after a one-byte change."
else
  echo "ERROR: tampered file was accepted as a valid signature."
  exit 1
fi
echo

echo "============================================================"
echo "Demo complete. Encryption, signatures and tamper checks all behaved as expected."
echo "============================================================"
