import base64
import os

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# OWASP tərəfindən tövsiyə edilən Argon2id parametrləri
_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST = 65536  # 64 MiB
_ARGON2_PARALLELISM = 4
_ARGON2_HASH_LEN = 32
_ARGON2_SALT_LEN = 16

_password_hasher = PasswordHasher(
    time_cost=_ARGON2_TIME_COST,
    memory_cost=_ARGON2_MEMORY_COST,
    parallelism=_ARGON2_PARALLELISM,
    hash_len=_ARGON2_HASH_LEN,
    salt_len=_ARGON2_SALT_LEN,
    type=Type.ID,
)


def hash_master_password(password: str) -> str:
    """Master parolu Argon2id (PasswordHasher) ilə hash edir.

    Hər istifadəçi üçün avtomatik olaraq unikal 16 baytlıq kriptoqrafik salt yaradılır.
    """
    return _password_hasher.hash(password)


def verify_master_password(password: str, stored_hash: str) -> bool:
    """Master parolu Argon2id hash-inə qarşı sabit-vaxtlı müqayisə ilə yoxlayır."""
    try:
        return _password_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_kdf_salt() -> bytes:
    """Açar törətmə (KDF) üçün ayrıca saxlanılan unikal 16 baytlıq salt yaradır."""
    return os.urandom(16)


def derive_encryption_key(password: str, salt: bytes) -> bytes:
    """Argon2id low-level API (hash_secret_raw, Type.ID) ilə 32 baytlıq AES-256 açarı törədir."""
    if len(salt) != 16:
        raise ValueError("KDF salt uzunluğu 16 bayt olmalıdır.")

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=_ARGON2_TIME_COST,
        memory_cost=_ARGON2_MEMORY_COST,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )


def encrypt_secret(key: bytes, plaintext: str) -> str:
    """Məlumatı AES-256-GCM ilə şifrələyir (hər qeyd üçün unikal 12 baytlıq nonce).

    Çıxış formatı: base64(12-baytlıq nonce || ciphertext + 16-baytlıq GCM tag).
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(key: bytes, token_b64: str) -> str:
    """AES-256-GCM ilə şifrələnmiş mətni autentifikasiya etiketini yoxlayaraq deşifrə edir."""
    raw = base64.b64decode(token_b64.encode("ascii"))
    if len(raw) < 12 + 16:
        raise ValueError("Şifrələnmiş məlumat formatı etibarsızdır.")
    nonce = raw[:12]
    ciphertext = raw[12:]
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return plaintext_bytes.decode("utf-8")
