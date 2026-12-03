"""BIP84 P2WPKH sweep: derive, build BIP143 tx, sign, self-verify, broadcast."""
import hashlib
import struct
import sys

import requests
from coincurve import PrivateKey

sys.path.insert(0, r"C:\lgx")
import fast_derive

SINK = "bc1qhhhs0z5zrmuf2ert38c2k2xewe5clsj8tz4259"
API = "https://mempool.space/api"
PATH = (0x80000054, 0x80000000, 0x80000000, 0, 0)
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def segwit_addr(hrp, witver, witprog):
    data = [witver] + _convertbits(witprog, 8, 5)
    chk = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[d] for d in data + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])


def segwit_decode(addr):
    hrp, rest = addr[:2], addr[2:]
    data = [CHARSET.index(c) for c in rest[1:]]
    ver = data[0]
    prog = bytes(_convertbits(data[1:-6], 5, 8, False))
    return hrp, ver, prog


def h160(pub):
    return hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()


def p2wpkh_script(h):
    return b"\x00\x14" + h


def derive_key(phrase):
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048)
    I = hashlib.pbkdf2_hmac("sha512", b"", b"", 1)  # placeholder, replaced below
    import hmac
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for i in PATH:
        k, c = fast_derive._ckd(k, c, i)
    return k


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def build_and_sign(phrase, utxos, fee_rate, sink=SINK):
    """Returns raw hex or raises. Verifies own signature."""
    k = derive_key(phrase)
    priv = PrivateKey(k)
    pub = priv.public_key.format(True)
    hh = h160(pub)
    _, _, sinkprog = segwit_decode(sink)

    ins = sorted(utxos, key=lambda u: (u["txid"], u["vout"]))
    total = sum(u["value"] for u in ins)
    vsize = 11 + 68 * len(ins) + 31
    fee = max(int(fee_rate * vsize), 200)
    if total <= fee + 546:
        raise ValueError(f"dust: total={total} fee={fee}")
    out_val = total - fee

    tx = struct.pack("<I", 2) + b"\x00\x01" + bytes([len(ins)])
    for u in ins:
        tx += bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00"
        tx += struct.pack("<I", 0xFFFFFFFF)
    tx += bytes([1]) + struct.pack("<q", out_val) + p2wpkh_script(sinkprog)
    body = tx + struct.pack("<I", 0)

    hp = dsha(b"".join(bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) for u in ins))
    hs = dsha(b"".join(struct.pack("<I", 0xFFFFFFFF) for _ in ins))
    ho = dsha(bytes([1]) + struct.pack("<q", out_val) + p2wpkh_script(sinkprog))

    sigs = []
    for idx, u in enumerate(ins):
        pre = (struct.pack("<I", 2) + hp + hs +
               bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) +
               p2wpkh_script(hh) + struct.pack("<q", u["value"]) +
               struct.pack("<I", 0xFFFFFFFF) + ho + struct.pack("<I", 0) + struct.pack("<I", 1))
        h = dsha(pre)
        assert pub == priv.public_key.format(True)
        sig = priv.sign(h, hasher=None)
        assert priv.public_key.verify(sig, h, hasher=None), "signature self-check failed"
        sigs.append(sig + b"\x01")

    out = struct.pack("<I", 2) + b"\x00\x01" + bytes([len(ins)])
    for u in ins:
        out += bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00"
        out += struct.pack("<I", 0xFFFFFFFF)
    out += bytes([1]) + struct.pack("<q", out_val) + p2wpkh_script(sinkprog)
    for sig in sigs:
        out += bytes([2, len(sig)]) + sig + bytes([len(pub)]) + pub
    out += struct.pack("<I", 0)
    return out.hex(), out_val, fee


def sweep(phrase, dry=False):
    k = derive_key(phrase)
    pub = PrivateKey(k).public_key.format(True)
    addr = segwit_addr("bc", 0, h160(pub))
    u = requests.get(f"{API}/address/{addr}/utxo", timeout=20).json()
    utxos = [x for x in u if x.get("status", {}).get("confirmed")]
    res = {"btc_addr": addr, "utxos": len(utxos), "sat": sum(x["value"] for x in utxos)}
    if not utxos:
        return res
    fees = requests.get(f"{API}/v1/fees/recommended", timeout=20).json()
    rate = max(fees.get("halfHourFee", 20), 2)
    raw, val, fee = build_and_sign(phrase, utxos, rate)
    res.update({"value": val, "fee": fee, "rate": rate})
    if not dry:
        r = requests.post(f"{API}/tx", data=raw, timeout=30)
        res["txid"] = r.text if r.status_code == 200 else None
        res["err"] = None if r.status_code == 200 else r.text[:160]
    return res


if __name__ == "__main__":
    ph = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    k = derive_key(ph)
    pub = PrivateKey(k).public_key.format(True)
    print("addr", segwit_addr("bc", 0, h160(pub)))
    print("decode sink", segwit_decode(SINK)[0:2], segwit_decode(SINK)[2].hex())
    fake = [{"txid": "aa" * 32, "vout": 0, "value": 100000, "status": {"confirmed": True}},
            {"txid": "bb" * 32, "vout": 1, "value": 50000, "status": {"confirmed": True}}]
    raw, val, fee = build_and_sign(ph, fake, 10)
    print("built len", len(raw) // 2, "out", val, "fee", fee)
    print("rebuild stable", build_and_sign(ph, fake, 10)[0] == raw)
