import base64
import os
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .models import AesKey


class AesService:
    def generate_secret_key(self) -> AesKey:
        key_bytes = os.urandom(32)
        iv_bytes = os.urandom(16)
        return AesKey(
            key=base64.b64encode(key_bytes).decode("ascii"),
            iv=base64.b64encode(iv_bytes).decode("ascii"),
        )

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        key = base64.b64decode(aes_key.key.encode("ascii"))
        iv = base64.b64decode(aes_key.iv.encode("ascii"))

        padder = sym_padding.PKCS7(128).padder()
        padded_data = padder.update(plain_text.encode("utf-8")) + padder.finalize()

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        cipher_bytes = encryptor.update(padded_data) + encryptor.finalize()
        return base64.b64encode(cipher_bytes).decode("ascii")

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        key = base64.b64decode(aes_key.key.encode("ascii"))
        iv = base64.b64decode(aes_key.iv.encode("ascii"))
        cipher_bytes = base64.b64decode(cipher_text.encode("ascii"))

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(cipher_bytes) + decryptor.finalize()

        unpadder = sym_padding.PKCS7(128).unpadder()
        plain_bytes = unpadder.update(padded_data) + unpadder.finalize()
        return plain_bytes.decode("utf-8")