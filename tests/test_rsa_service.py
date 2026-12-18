from crypto_shared import RsaService


def test_rsa_encrypt_decrypt_roundtrip():
    service = RsaService(key_size=2048)
    keys = service.generate_crypto_keys()

    plain = "secret-session-key-123"
    cipher = service.encrypt(keys.public_key, plain)

    assert cipher != plain
    assert service.decrypt(keys.private_key, cipher) == plain