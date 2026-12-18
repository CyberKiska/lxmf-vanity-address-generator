"""Public test data for the Metal benchmark. Never use a benchmark identity."""

from array import array
import hashlib
from itertools import chain
import json
from pathlib import Path
import re
import struct
import sys


GOLDEN = Path(__file__).resolve().parents[3] / "testdata/rns-1.4.2-golden.json"
GOLDEN_SHA256 = "660737db20058733d6d847e4005e59115cc455b7168ce4071e1408cf6001d204"
# Largest geometry covered by the original M1 study.
MAX_THREADS = 32768
MAX_BATCH = 128
MAX_HITS = 4096
PUBLIC_TAG = b"LXMFPUB1"

P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
OFF = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]
WID = [26, 25] * 5
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
     0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
     0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
     0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
     0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
     0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
     0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
     0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]


def inv(x): return pow(x, P - 2, P)


def recover_x(y, sign):
    x2 = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return P - x if x % 2 != sign else x


BY = 4 * inv(5) % P
BX = recover_x(BY, 0)
B = (BX, BY, 1, BX * BY % P)
ZERO = (0, 1, 1, 0)


def add(p, q):  # RFC 8032 extended twisted Edwards addition (also doubles)
    X1, Y1, Z1, T1 = p
    X2, Y2, Z2, T2 = q
    a, b = (Y1 - X1) * (Y2 - X2) % P, (Y1 + X1) * (Y2 + X2) % P
    c, d = T1 * 2 * D * T2 % P, Z1 * 2 * Z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(k, p):
    r = ZERO
    while k:
        if k & 1:
            r = add(r, p)
        p, k = add(p, p), k >> 1
    return r


def clamp(k): return (k & ((1 << 255) - 8)) | (1 << 254)
def u_of(p): return (p[2] + p[1]) * inv(p[2] - p[1]) % P
def x25519_pub(k): return u_of(mul(clamp(k), B)).to_bytes(32, 'little')


def ed25519_pub(seed):
    a = clamp(int.from_bytes(hashlib.sha512(seed).digest()[:32], 'little'))
    X, Y, Z, _ = mul(a, B)
    zi = inv(Z)
    x, y = X * zi % P, Y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


NH = hashlib.sha256(b"lxmf.delivery").digest()[:10]


def address(xpub, edpub):
    ih = hashlib.sha256(xpub + edpub).digest()[:16]
    return hashlib.sha256(NH + ih).digest()[:16]


def limbs(v): return [(v % P >> o) & ((1 << w) - 1) for o, w in zip(OFF, WID)]


def pattern(prefix, postfix):
    if (not 1 <= len(prefix) + len(postfix) <= 32
            or not re.fullmatch(r"[0-9a-fA-F]+", prefix + postfix)):
        raise ValueError("invalid pattern")
    m = ['0'] * 32
    v = ['0'] * 32
    for i, c in enumerate(prefix):
        m[i], v[i] = 'f', c
    for i, c in enumerate(postfix):
        m[32 - len(postfix) + i], v[32 - len(postfix) + i] = 'f', c
    return struct.unpack('>4I', bytes.fromhex(''.join(m))), struct.unpack('>4I', bytes.fromhex(''.join(v)))


def matches(addr, prefix, postfix):
    h = addr.hex()
    return h.startswith(prefix.lower()) and h.endswith(postfix.lower())


def pad_schedule():
    w = [0x80000000] + [0] * 14 + [512]
    r = lambda x, n: ((x >> n) | (x << (32 - n))) & 0xffffffff
    for t in range(16, 64):
        s0 = r(w[t - 15], 7) ^ r(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = r(w[t - 2], 17) ^ r(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & 0xffffffff)
    return [(k + x) & 0xffffffff for k, x in zip(K, w)]


def public_fixture():
    data = GOLDEN.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != GOLDEN_SHA256:
        raise ValueError("unexpected public fixture")
    golden = json.loads(data)
    scalar = int.from_bytes(bytes.fromhex(golden["x25519_private"]), "little")
    seed = bytes.fromhex(golden["ed25519_seed"])
    if address(x25519_pub(scalar), ed25519_pub(seed)).hex() != golden["lxmf_address"]:
        raise ValueError("fixture mismatch")
    return scalar, seed


def encode_fixture(k0, seed, T, prefix, postfix):
    """Serialize public test vectors only. Python arithmetic here is variable time."""
    if not 1 <= T <= MAX_THREADS or len(seed) != 32 or k0 != clamp(k0):
        raise ValueError("invalid fixture")
    edpub = ed25519_pub(seed)
    q = mul(8 * T, B)  # per-thread step Q' = T*[8]B, affine Niels form
    zi = inv(q[2])
    qx, qy = q[0] * zi % P, q[1] * zi % P
    niels = limbs(qy + qx) + limbs(qy - qx) + limbs(2 * D * qx * qy)
    mask, pat = pattern(prefix, postfix)
    params = [T, *mask, *pat, *struct.unpack('>2I', NH[:8]), (NH[8] << 24) | (NH[9] << 16),
              *struct.unpack('>8I', edpub), *niels, *pad_schedule()]
    # Keep only packed words. The device layout groups a limb from all lanes
    # together. Retaining a row per lane and a Python integer per limb is costly.
    columns = [array("I") for _ in range(40)]
    p, step = mul(k0, B), mul(8, B)
    for _ in range(T):
        for column, word in zip(columns, chain.from_iterable(map(limbs, p)), strict=True):
            column.append(word)
        p = add(p, step)
    if columns[0].itemsize != 4 or len(params) != 114:
        raise ValueError("unexpected Metal parameter layout")
    if sys.byteorder != "little":
        for column in columns:
            column.byteswap()
    return b"".join([struct.pack("<114I", *params), *columns, PUBLIC_TAG])


def setup(out, manifest, T, prefix, postfix):
    # Both paths must be new. The old second file stored a scalar and seed.
    # Keep the argument position, but write only public experiment settings.
    binary = encode_fixture(*public_fixture(), T, prefix, postfix)
    settings = {"fixture": GOLDEN_SHA256, "threads": T, "prefix": prefix, "postfix": postfix}
    with open(out, "xb") as data, open(manifest, "x", encoding="ascii") as description:
        data.write(binary)
        json.dump(settings, description)
        description.write("\n")
    print(f"public RNS fixture, params=114 words, T={T}")


def settings_from(manifest):
    with open(manifest, "rb") as f:
        data = f.read(513)
    if len(data) > 512:
        raise ValueError("invalid manifest")
    settings = json.loads(data)
    if (type(settings) is not dict or set(settings) != {"fixture", "threads", "prefix", "postfix"}
            or settings["fixture"] != GOLDEN_SHA256 or type(settings["threads"]) is not int
            or not 1 <= settings["threads"] <= MAX_THREADS
            or not all(isinstance(settings[k], str) for k in ("prefix", "postfix"))):
        raise ValueError("expected a public fixture manifest")
    prefix, postfix = settings["prefix"], settings["postfix"]
    pattern(prefix, postfix)
    return settings["threads"], prefix, postfix


def record(expression):
    # Even a broken host can supply at most one bounded line at each position.
    line = sys.stdin.readline(257)
    match = re.fullmatch(expression + r"\n", line)
    if not match:
        raise ValueError("missing or malformed record")
    return match.groups()


def verify(manifest, G):
    T, prefix, postfix = settings_from(manifest)
    if not 1 <= G <= MAX_BATCH:
        raise ValueError("invalid batch")
    fields = record(r"launches=([0-9]+) candidates=([0-9]+) T=([0-9]+) G=([0-9]+) setup=([a-f0-9]{64})")
    launches, count, lanes, batch = map(int, fields[:4])
    if ((lanes, batch) != (T, G) or launches % 4 or count != launches * T * G
            or not 0 < count < 2**32):
        raise ValueError("inconsistent report dimensions")
    k0, seed = public_fixture()
    expected = hashlib.sha256(encode_fixture(k0, seed, T, prefix, postfix)).hexdigest()
    if fields[4] != expected:
        raise ValueError("wrong setup")
    for t in range(min(T, 4)):
        words, = record(rf"dbg {t}((?: [a-f0-9]{{8}}){{8}})")
        key = struct.pack("<8I", *(int(word, 16) for word in words.split()))
        if key != x25519_pub(k0 + 8 * t):
            raise ValueError("mismatched key")
    reported = int(record(r"hitcount ([0-9]+)")[0])
    if reported > min(MAX_HITS, count):
        raise ValueError("invalid hit count")
    edpub = ed25519_pub(seed)
    hits = set()
    for _ in range(reported):
        t, launch, j = map(int, record(r"hit ([0-9]+) ([0-9]+) ([0-9]+)"))
        if t >= T or launch >= launches or j >= G or (t, launch, j) in hits:
            raise ValueError("unexpected record")
        k = k0 + 8 * (t + T * (launch * G + j))
        if not matches(address(x25519_pub(k), edpub), prefix, postfix):
            raise ValueError("mismatched address")
        hits.add((t, launch, j))
    if sys.stdin.read(1) or matches(address(x25519_pub(k0), edpub), prefix, postfix) != ((0, 0, 0) in hits):
        raise ValueError("trailing records or incorrect first fixture result")
    print(f"debug u vs CPU: {min(T, 4)} ok, reported hits verified: {len(hits)}")


def main(args):
    try:
        if len(args) in (5, 6) and args[0] == "setup":
            setup(args[1], args[2], int(args[3]), args[4], args[5] if len(args) == 6 else "")
        elif len(args) == 3 and args[0] == "verify":
            verify(args[1], int(args[2]))
        else:
            print("usage: host.py setup OUT MANIFEST T PREFIX [POSTFIX] | verify MANIFEST G",
                  file=sys.stderr)
            return 2
    except (ValueError, OSError, struct.error, KeyError):
        # Never echo input records, paths, legacy secrets or parse exceptions.
        print("Metal fixture or report rejected. Use a new public setup and matching host.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
