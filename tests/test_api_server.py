from fastapi.testclient import TestClient

from crypto_shared import AesService, RsaService
from services.api_server.app.main import app


def test_key_pool_session_and_encrypted_messages():
    rsa_service = RsaService(key_size=2048)
    aes_service = AesService()

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200

        keys_resp = client.get("/keys")
        assert keys_resp.status_code == 200
        keys_data = keys_resp.json()
        assert keys_data["count"] == 10

        pub_key_0 = keys_data["keys"][0]["public_key"]
        aes_key = aes_service.generate_secret_key()

        session_resp = client.post(
            "/sessions",
            json={
                "client_id": "client-a",
                "key_pair_index": 0,
                "encrypted_aes_key": rsa_service.encrypt(pub_key_0, aes_key.key),
                "encrypted_aes_iv": rsa_service.encrypt(pub_key_0, aes_key.iv),
            },
        )
        assert session_resp.status_code == 201
        session_id = session_resp.json()["session_id"]

        cipher_text = aes_service.encrypt(aes_key, "Зашифроване повідомлення")
        send_resp = client.post(
            "/messages",
            json={
                "session_id": session_id,
                "sender_id": "client-a",
                "cipher_text": cipher_text,
            },
        )
        assert send_resp.status_code == 201

        inbox_resp = client.get(f"/messages/{session_id}")
        assert inbox_resp.status_code == 200
        messages = inbox_resp.json()["messages"]
        assert len(messages) == 1
        assert messages[0]["plain_text"] == "Зашифроване повідомлення"