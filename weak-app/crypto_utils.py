# BU FAYL QƏSDƏN ZƏİFDİR, YALNIZ TƏHLÜKƏSİZLİK TESTİ ÜÇÜNDÜR

import base64
import hashlib

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def hash_master_password(password: str) -> str:
    """Master parolu salt-sız sadə SHA-256 ilə hash edir.

    Niyə zəifdir:
    1. Salt yoxdur -> eyni parolu seçən istifadəçilərin hash-ləri eyni olur
       və rainbow table hücumlarına qarşı tam müdafiəsizdir.
    2. SHA-256 sürətli ümumi məqsədli hash funksiyasıdır -> GPU/Hashcat (-m 1400)
       ilə saniyədə milyardlarla sınaq etmək mümkündür.
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_master_password(password: str, stored_hash: str) -> bool:
    """Daxil edilmiş parolun SHA-256 hash-ini saxlanılmış hash ilə müqayisə edir."""
    return hash_master_password(password) == stored_hash


def derive_encryption_key(password: str) -> bytes:
    """Vault şifrələmə açarını salt-sız SHA-256 ilə törədir (32 bayt).

    Niyə zəifdir:
    1. Salt və iterasiya/yaddaş çətinliyi (KDF) yoxdur (Argon2id/PBKDF2 əvəzinə).
    2. Master parol təxmin edilərsə və ya eynidirsə, açar dərhal əldə olunur.
    """
    return hashlib.sha256(password.encode("utf-8")).digest()


def encrypt_secret(key: bytes, plaintext: str) -> str:
    """Vault məlumatını AES-256-ECB rejimində şifrələyir.

    Niyə zəifdir:
    1. ECB rejimi deterministikdir (IV/nonce istifadə olunmur): eyni parol iki
       fərqli qeyddə saxlanıldıqda bazada eyni şifrəli mətn (ciphertext) yaranır
       və parol təkrarı dərhal aşkarlanır.
    2. Autentifikasiya etiketi (AEAD / GCM tag) yoxdur: şifrəli mətn bazada
       dəyişdirilsə belə bütövlük pozuntusu aşkar edilmir.
    """
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_secret(key: bytes, ciphertext_b64: str) -> str:
    """AES-256-ECB ilə şifrələnmiş mətni deşifrə edir."""
    ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"))
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext_bytes = unpadder.update(padded_data) + unpadder.finalize()
    return plaintext_bytes.decode("utf-8")
