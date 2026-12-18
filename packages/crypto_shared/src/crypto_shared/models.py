from dataclasses import dataclass


@dataclass
class RsaKeys:
    public_key: str
    private_key: str


@dataclass
class AesKey:
    key: str
    iv: str