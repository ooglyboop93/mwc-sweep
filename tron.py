"""Tron TRX sweep: TronGrid builds the raw tx, we sign txID and broadcast."""
import hashlib
import sys

import requests
from coincurve import PrivateKey
from eth_utils import keccak
import base58

sys.path.insert(0, r"C:\lgx")
import fast_derive

SINK = open(r"C:\lgx\state\tron_sink.txt", encoding="utf-8").read().strip()
API = "https://api.trongrid.io"
PATH = (0x8000002C, 0x800000C3, 0x80000000, 0, 0)  # m/44'/195'/0'/0/0


def derive_key(phrase):
    import hashlib as h
    import hmac
    seed = h.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048)
    I = hmac.new(b"Bitcoin seed", seed, h.sha512).digest()
    k, c = I[:32], I[32:]
    for i in PATH:
        k, c = fast_derive._ckd(k, c, i)
    return k


def address(pub_uncompressed):
    return base58.b58encode_check(b"\x41" + keccak(pub_uncompressed[1:])[12:]).decode()


def base58check_decode(s):
    return base58.b58decode_check(s)


def sweep(phrase, dry=False):
    k = derive_key(phrase)
    priv = PrivateKey(k)
    addr = address(priv.public_key.format(False))
    try:
        acc = requests.post(f"{API}/wallet/getaccount",
                            json={"address": addr, "visible": True}, timeout=20).json()
    except Exception as e:
        return {"trx_addr": addr, "err": f"{type(e).__name__}"}
    bal = acc.get("balance", 0)
    res = {"trx_addr": addr, "sun": bal}
    if bal <= 2_000_000:  # < 2 TRX, bandwidth/fee margin
        return res
    send = bal - 1_100_000
    tx = requests.post(f"{API}/wallet/createtransaction",
                       json={"owner_address": addr, "to_address": SINK,
                             "amount": send, "visible": True}, timeout=20).json()
    if "txID" not in tx:
        res["err"] = tx
        return res
    sig = priv.sign_recoverable(bytes.fromhex(tx["txID"]), hasher=None)
    tx["signature"] = [(sig[:64] + bytes([sig[64] + 27])).hex()]
    res["send"] = send
    if dry:
        return res
    r = requests.post(f"{API}/wallet/broadcasttransaction", json=tx, timeout=25).json()
    res["broadcast"] = {k2: r.get(k2) for k2 in ("result", "txid", "code", "message") if k2 in r}
    return res


if __name__ == "__main__":
    ph = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    k = derive_key(ph)
    a = address(PrivateKey(k).public_key.format(False))
    print("addr", a)
    print("valid", base58check_decode(a)[:1].hex() == "41", len(base58check_decode(a)))
    print(sweep(ph, dry=True))
