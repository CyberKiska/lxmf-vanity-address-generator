# Host-side math for the Metal prototype (stdlib only).
#   setup <out.bin> <secret.txt> <T> <prefix> <postfix>
#   verify <secret.txt> <G>   (reads GPU output on stdin)
import hashlib, secrets, struct, sys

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


def setup(out, secret, T, prefix, postfix):
    seed = secrets.token_bytes(32)
    while True:  # clamped start with room for 2^40 steps of 8
        k0 = clamp(int.from_bytes(secrets.token_bytes(32), 'little'))
        if k0 + 8 * 2**40 < 2**255:
            break
    edpub = ed25519_pub(seed)
    q = mul(8 * T, B)  # per-thread step Q' = T*[8]B, affine Niels form
    zi = inv(q[2])
    qx, qy = q[0] * zi % P, q[1] * zi % P
    niels = limbs(qy + qx) + limbs(qy - qx) + limbs(2 * D * qx * qy)
    mask, pat = pattern(prefix, postfix)
    params = [T, *mask, *pat, *struct.unpack('>2I', NH[:8]), (NH[8] << 24) | (NH[9] << 16),
              *struct.unpack('>8I', edpub), *niels, *pad_schedule()]
    # thread t starts at (k0 + 8t)*B; states are limb-major for coalesced loads
    cols, p, step = [], mul(k0, B), mul(8, B)
    for _ in range(T):
        cols.append(sum((limbs(c) for c in p), []))
        p = add(p, step)
    states = [cols[t][i] for i in range(40) for t in range(T)]
    with open(out, 'wb') as f:
        f.write(struct.pack(f'<{len(params)}I', *params))
        f.write(struct.pack(f'<{len(states)}I', *states))
    with open(secret, 'w') as f:  # disposable benchmark identity, never used
        f.write(f'{k0:x} {seed.hex()} {T} {prefix or "-"} {postfix or "-"}\n')
    print(f'params={len(params)} words, T={T}')


def verify(secret, G):
    k0h, seedh, T, prefix, postfix = [x if x != '-' else '' for x in open(secret).read().split()]
    k0, seed, T = int(k0h, 16), bytes.fromhex(seedh), int(T)
    edpub = ed25519_pub(seed)
    good = bad = dbg_ok = dbg_bad = 0
    first = None
    for line in sys.stdin:
        f = line.split()
        if not f:
            continue
        if f[0] == 'dbg':
            t, words = int(f[1]), [int(x, 16) for x in f[2:10]]
            ok = struct.pack('<8I', *words) == x25519_pub(k0 + 8 * t)
            dbg_ok += ok
            dbg_bad += not ok
        elif f[0] == 'hit':
            t, L, j = map(int, f[1:4])
            k = k0 + 8 * (t + T * (L * G + j))
            u = x25519_pub(k)
            a = address(u, edpub)
            if matches(a, prefix, postfix):
                good += 1
                first = first or (k.to_bytes(32, 'little').hex(), seedh, u.hex(), a.hex())
            else:
                bad += 1
        else:
            print(line.rstrip())
    print(f'debug u vs CPU: {dbg_ok} ok, {dbg_bad} bad; hits verified on CPU: {good} ok, {bad} bad')
    if first:
        print('first', *first)


if __name__ == '__main__':
    if sys.argv[1] == 'setup':
        setup(sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5], sys.argv[6] if len(sys.argv) > 6 else '')
    else:
        verify(sys.argv[2], int(sys.argv[3]))
