"""Fast BIP39->address: vectorised mnemonic build + manual BIP32 + coincurve.

Path m/44'/60'/0'/0/0. No eth_account, no bip_utils on the hot path.
"""
import hashlib
import hmac
import os

from coincurve import PrivateKey
from eth_utils import keccak

BASE = os.path.dirname(os.path.abspath(__file__))
_wl = os.path.join(BASE, "state", "bip39.txt")
if os.path.exists(_wl):
    WORDS = open(_wl, encoding="utf-8").read().split()
else:
    from mnemonic import Mnemonic
    WORDS = Mnemonic("english").wordlist

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def entropy_to_mnemonic(e16):
    bits = int.from_bytes(e16, "big") << 4
    bits |= hashlib.sha256(e16).digest()[0] >> 4
    return " ".join(WORDS[(bits >> ((11 - i) * 11)) & 0x7FF] for i in range(12))


def entropy_batch_to_mnemonics(arr):
    """arr: list of 16-byte entropies -> list of mnemonic strings."""
    out = []
    for e16 in arr:
        bits = int.from_bytes(e16, "big") << 4
        bits |= hashlib.sha256(e16).digest()[0] >> 4
        out.append(" ".join([WORDS[(bits >> ((11 - i) * 11)) & 0x7FF] for i in range(12)]))
    return out


def _ckd(k, c, i):
    if i >= 0x80000000:
        data = b"\x00" + k
    else:
        data = PrivateKey(k).public_key.format(True)
    I = hmac.new(c, data + i.to_bytes(4, "big"), hashlib.sha512).digest()
    il = int.from_bytes(I[:32], "big")
    return ((il + int.from_bytes(k, "big")) % N).to_bytes(32, "big"), I[32:]


def derive(m):
    seed = hashlib.pbkdf2_hmac("sha512", m.encode(), b"mnemonic", 2048)
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for i in (0x8000002C, 0x8000003C, 0x80000000, 0, 0):
        k, c = _ckd(k, c, i)
    pub = PrivateKey(k).public_key.format(False)
    return keccak(pub[1:])[12:], k.hex()


# dataset expansion scope: m/44'/60'/0'/0/{0,1,2} and m/44'/60'/{1,2}'/0/0
EV_PATHS = [(0x8000002C, 0x8000003C, 0x80000000, 0, 0),
            (0x8000002C, 0x8000003C, 0x80000000, 0, 1),
            (0x8000002C, 0x8000003C, 0x80000000, 0, 2),
            (0x8000002C, 0x8000003C, 0x80000001, 0, 0),
            (0x8000002C, 0x8000003C, 0x80000002, 0, 0)]


def derive_paths(m):
    """All EVM addresses+keys in the expansion scope for one phrase."""
    seed = hashlib.pbkdf2_hmac("sha512", m.encode(), b"mnemonic", 2048)
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    root_k, root_c = I[:32], I[32:]
    out = []
    for path in EV_PATHS:
        k, c = root_k, root_c
        for i in path:
            k, c = _ckd(k, c, i)
        pub = PrivateKey(k).public_key.format(False)
        out.append((keccak(pub[1:])[12:], k.hex()))
    return out


def addr_from_mnemonic(m):
    return derive(m)


def scan_entropies(ents):
    """ents: list of 16-byte entropies -> list of (raw20, keyhex, mnemonic)."""
    ms = entropy_batch_to_mnemonics(ents)
    out = []
    for m in ms:
        raw, k = derive(m)
        out.append((raw, k, m))
    return out


if __name__ == "__main__":
    import time
    v = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    raw, k = derive(v)
    print("addr", "0x" + raw.hex(), "key", k)
    ents = [i.to_bytes(16, "big") for i in range(200)]
    t = time.time()
    scan_entropies(ents)
    print("addr/s", round(200 / (time.time() - t)))
