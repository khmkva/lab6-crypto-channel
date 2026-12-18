from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Dict, List
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from crypto_shared import AesKey, AesService, RsaKeys, RsaService

rsa_service = RsaService(key_size=2048)
aes_service = AesService()


@dataclass
class SessionRecord:
    session_id: str
    client_id: str
    key_pair_index: int
    aes_key: AesKey


@dataclass
class MessageRecord:
    message_id: str
    session_id: str
    sender_id: str
    cipher_text: str


class KeyPairItem(BaseModel):
    index: int
    public_key: str


class KeyPoolResponse(BaseModel):
    count: int
    keys: List[KeyPairItem]


class SessionCreateRequest(BaseModel):
    client_id: str
    key_pair_index: int
    encrypted_aes_key: str
    encrypted_aes_iv: str


class SessionCreateResponse(BaseModel):
    session_id: str
    client_id: str
    key_pair_index: int


class MessageSendRequest(BaseModel):
    session_id: str
    sender_id: str
    cipher_text: str


class MessageSendResponse(BaseModel):
    message_id: str
    session_id: str
    sender_id: str


class MessageInboxItem(BaseModel):
    message_id: str
    session_id: str
    sender_id: str
    plain_text: str


class MessageInboxResponse(BaseModel):
    session_id: str
    messages: List[MessageInboxItem]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.rsa_pool: List[RsaKeys] = [rsa_service.generate_crypto_keys() for _ in range(10)]
    app.state.sessions: Dict[str, SessionRecord] = {}
    app.state.messages: List[MessageRecord] = []
    yield


app = FastAPI(title="Lab6 Crypto Channel API", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.get("/keys", response_model=KeyPoolResponse)
def get_keys() -> KeyPoolResponse:
    pool: List[RsaKeys] = app.state.rsa_pool
    return KeyPoolResponse(
        count=len(pool),
        keys=[KeyPairItem(index=i, public_key=k.public_key) for i, k in enumerate(pool)],
    )


@app.post("/sessions", response_model=SessionCreateResponse, status_code=201)
def create_session(payload: SessionCreateRequest) -> SessionCreateResponse:
    pool: List[RsaKeys] = app.state.rsa_pool
    if not (0 <= payload.key_pair_index < len(pool)):
        raise HTTPException(status_code=400, detail="Invalid key_pair_index")

    key_pair = pool[payload.key_pair_index]
    try:
        aes_key_b64 = rsa_service.decrypt(key_pair.private_key, payload.encrypted_aes_key)
        aes_iv_b64 = rsa_service.decrypt(key_pair.private_key, payload.encrypted_aes_iv)
    except (InvalidSignature, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Failed to decrypt AES parameters") from exc

    session_id = str(uuid4())
    app.state.sessions[session_id] = SessionRecord(
        session_id=session_id,
        client_id=payload.client_id,
        key_pair_index=payload.key_pair_index,
        aes_key=AesKey(key=aes_key_b64, iv=aes_iv_b64),
    )
    return SessionCreateResponse(
        session_id=session_id,
        client_id=payload.client_id,
        key_pair_index=payload.key_pair_index,
    )


@app.post("/messages", response_model=MessageSendResponse, status_code=201)
def send_message(payload: MessageSendRequest) -> MessageSendResponse:
    if payload.session_id not in app.state.sessions:
        raise HTTPException(status_code=404, detail="Session not found")

    message_id = str(uuid4())
    app.state.messages.append(
        MessageRecord(
            message_id=message_id,
            session_id=payload.session_id,
            sender_id=payload.sender_id,
            cipher_text=payload.cipher_text,
        )
    )
    return MessageSendResponse(
        message_id=message_id,
        session_id=payload.session_id,
        sender_id=payload.sender_id,
    )


@app.get("/messages/{session_id}", response_model=MessageInboxResponse)
def get_messages(session_id: str) -> MessageInboxResponse:
    session = app.state.sessions.get(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")

    items: List[MessageInboxItem] = []
    for msg in app.state.messages:
        if msg.session_id != session_id:
            continue
        try:
            plain = aes_service.decrypt(session.aes_key, msg.cipher_text)
        except ValueError as exc:
            raise HTTPException(status_code=500, detail="Failed to decrypt message") from exc
        items.append(
            MessageInboxItem(
                message_id=msg.message_id,
                session_id=msg.session_id,
                sender_id=msg.sender_id,
                plain_text=plain,
            )
        )
    return MessageInboxResponse(session_id=session_id, messages=items)