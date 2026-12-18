import argparse
import httpx

from crypto_shared import AesService, RsaService


def run_demo(base_url: str, client_id: str, key_index: int, message: str) -> None:
    rsa_service = RsaService(key_size=2048)
    aes_service = AesService()

    with httpx.Client(base_url=base_url, timeout=15.0) as client:
        health = client.get("/health")
        health.raise_for_status()
        print("Health:", health.json())

        keys_resp = client.get("/keys")
        keys_resp.raise_for_status()
        keys_data = keys_resp.json()
        public_key = keys_data["keys"][key_index]["public_key"]

        aes_key = aes_service.generate_secret_key()
        session_resp = client.post(
            "/sessions",
            json={
                "client_id": client_id,
                "key_pair_index": key_index,
                "encrypted_aes_key": rsa_service.encrypt(public_key, aes_key.key),
                "encrypted_aes_iv": rsa_service.encrypt(public_key, aes_key.iv),
            },
        )
        session_resp.raise_for_status()
        session_id = session_resp.json()["session_id"]
        print("Session created:", session_id)

        cipher_text = aes_service.encrypt(aes_key, message)
        send_resp = client.post(
            "/messages",
            json={
                "session_id": session_id,
                "sender_id": client_id,
                "cipher_text": cipher_text,
            },
        )
        send_resp.raise_for_status()
        print("Message sent:", send_resp.json()["message_id"])

        inbox_resp = client.get(f"/messages/{session_id}")
        inbox_resp.raise_for_status()
        print("Inbox:", inbox_resp.json())


def main() -> None:
    parser = argparse.ArgumentParser(description="Lab6 crypto channel console client")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--client-id", default="console-client-1")
    parser.add_argument("--key-index", type=int, default=0)
    parser.add_argument("--message", default="Привіт з консольного клієнта!")
    args = parser.parse_args()

    run_demo(args.base_url, args.client_id, args.key_index, args.message)


if __name__ == "__main__":
    main()