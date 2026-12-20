
import os
import base64
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "secret.key"


def generate_key():
    key = AESGCM.generate_key(bit_length=256)

    with open(KEY_FILE, "wb") as file:
        file.write(key)

    return key


def load_key():
    if not KEY_FILE.exists():
        return generate_key()

    return KEY_FILE.read_bytes()


def encrypt_data(plain_text):
    key = load_key()
    aes = AESGCM(key)

    nonce = os.urandom(12)

    encrypted = aes.encrypt(
        nonce,
        plain_text.encode("utf-8"),
        None
    )

    result = nonce + encrypted

    return base64.b64encode(result).decode("utf-8")


def decrypt_data(encrypted_text):
    key = load_key()
    aes = AESGCM(key)

    raw_data = base64.b64decode(encrypted_text)

    nonce = raw_data[:12]
    ciphertext = raw_data[12:]

    decrypted = aes.decrypt(
        nonce,
        ciphertext,
        None
    )

    return decrypted.decode("utf-8")


if __name__ == "__main__":
    original = "Customer CNIC: 12345-1234567-1"

    encrypted = encrypt_data(original)
    decrypted = decrypt_data(encrypted)

    print("Original:", original)
    print("Encrypted:", encrypted)
    print("Decrypted:", decrypted)
    print("Encryption test:", original == decrypted)
