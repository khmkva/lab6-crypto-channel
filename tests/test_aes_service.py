from crypto_shared import AesService


def test_aes_encrypt_decrypt_roundtrip():
    service = AesService()
    aes_key = service.generate_secret_key()

    plain = "Привіт, це тестове повідомлення з кирилицею!"
    cipher = service.encrypt(aes_key, plain)

    assert cipher != plain
    assert service.decrypt(aes_key, cipher) == plain