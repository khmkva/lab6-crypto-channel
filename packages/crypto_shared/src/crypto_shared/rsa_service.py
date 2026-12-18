import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .models import RsaKeys


class RsaService:
    def __init__(self, key_size: int = 2048) -> None:
        self._key_size = key_size

    def generate_crypto_keys(self) -> RsaKeys:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self._key_size,
        )
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return RsaKeys(
            public_key=base64.b64encode(public_pem).decode("ascii"),
            private_key=base64.b64encode(private_pem).decode("ascii"),
        )

    def encrypt(self, public_key: str, plain_text: str) -> str:
        public_pem = base64.b64decode(public_key.encode("ascii"))
        pub_key = serialization.load_pem_public_key(public_pem)
        cipher_bytes = pub_key.encrypt(
            plain_text.encode("utf-8"),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return base64.b64encode(cipher_bytes).decode("ascii")

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        private_pem = base64.b64decode(private_key.encode("ascii"))
        priv_key = serialization.load_pem_private_key(private_pem, password=None)
        cipher_bytes = base64.b64decode(cipher_text.encode("ascii"))
        plain_bytes = priv_key.decrypt(
            cipher_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return plain_bytes.decode("utf-8")