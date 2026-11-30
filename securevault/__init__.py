"""SecureVault: file encryption and digital signatures.

A CSSF3025 (Cyber Security, UPES) lab project that uses hybrid
encryption (AES-256-GCM + RSA-OAEP) and RSA-PSS signatures.
"""

__version__ = "1.0.0"

from securevault.crypto import SecureVaultError

__all__ = ["SecureVaultError", "__version__"]
