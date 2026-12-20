// Walk generator on the GPU, two kernels per launch.
// walk: thread t walks X25519 scalars k0 + 8*(t + T*n) as Edwards points P += Q'
//   (Q' = T*[8]B) and converts G points to canonical Montgomery u with one batched inversion.
// hash: one thread per u hashes u || edpub into the lxmf.delivery address and reports matches.
// Only public data reaches the GPU: k0 and the Ed25519 seed stay on the host.
#include <metal_stdlib>
using namespace metal;
#define UNROLL _Pragma("clang loop unroll(full)")
#ifndef G
#define G 64
#endif

struct fe { uint v[10]; };
struct Params {
    uint T, mask[4], pat[4], nh0, nh1, nh89, ed[8];
    uint qyx[10], qymx[10], qxy2d[10];
    uint kwpad[64];
};

#define W(i) (((i) & 1) ? 25u : 26u)
#define M(i) (((i) & 1) ? 0x1ffffffu : 0x3ffffffu)

inline void carry(thread fe &h) {
    UNROLL for (int i = 0; i < 9; i++) { uint c = h.v[i] >> W(i); h.v[i] &= M(i); h.v[i + 1] += c; }
    uint c = h.v[9] >> 25; h.v[9] &= 0x1ffffff; h.v[0] += 19 * c;
    c = h.v[0] >> 26; h.v[0] &= 0x3ffffff; h.v[1] += c;
}
inline fe add(fe f, fe g) { fe h; for (int i = 0; i < 10; i++) h.v[i] = f.v[i] + g.v[i]; carry(h); return h; }
inline fe sub(fe f, fe g) {  // + 4p keeps limbs non-negative
    fe h;
    UNROLL for (int i = 0; i < 10; i++) h.v[i] = f.v[i] + (i == 0 ? 0xfffffb4u : ((i & 1) ? 0x7fffffcu : 0xffffffcu)) - g.v[i];
    carry(h); return h;
}
inline fe mul(fe f, fe g) {
    ulong a[10];
    uint g19[10];
    UNROLL for (int j = 0; j < 10; j++) { a[j] = 0; g19[j] = 19 * g.v[j]; }
    UNROLL for (int i = 0; i < 10; i++)
        UNROLL for (int j = 0; j < 10; j++) {
            ulong p = (ulong)f.v[i] * (i + j < 10 ? g.v[j] : g19[j]);
            if ((i & 1) && (j & 1)) p <<= 1;
            a[(i + j) % 10] += p;
        }
    UNROLL for (int i = 0; i < 9; i++) { ulong c = a[i] >> W(i); a[i] &= M(i); a[i + 1] += c; }
    ulong c = a[9] >> 25; a[9] &= 0x1ffffff; a[0] += 19 * c;
    c = a[0] >> 26; a[0] &= 0x3ffffff; a[1] += c;
    fe h; UNROLL for (int i = 0; i < 10; i++) h.v[i] = (uint)a[i];
    return h;
}
inline fe sqn(fe f, int n) { for (int i = 0; i < n; i++) f = mul(f, f); return f; }
inline fe invert(fe z) {  // z^(p-2)
    fe t0 = mul(z, z);
    fe t1 = mul(z, sqn(t0, 2));
    t0 = mul(t0, t1);
    t1 = mul(t1, mul(t0, t0));          // 2^5 - 1
    t1 = mul(sqn(t1, 5), t1);           // 2^10 - 1
    fe t2 = mul(sqn(t1, 10), t1);       // 2^20 - 1
    t2 = mul(sqn(t2, 20), t2);          // 2^40 - 1
    t1 = mul(sqn(t2, 10), t1);          // 2^50 - 1
    t2 = mul(sqn(t1, 50), t1);          // 2^100 - 1
    t2 = mul(sqn(t2, 100), t2);         // 2^200 - 1
    t1 = mul(sqn(t2, 50), t1);          // 2^250 - 1
    return mul(sqn(t1, 5), t0);         // 2^255 - 21
}
inline void ripple(thread fe &h) { for (int i = 0; i < 9; i++) { uint c = h.v[i] >> W(i); h.v[i] &= M(i); h.v[i + 1] += c; } }
inline void tobytes(fe t, thread uint *w) {  // canonical little-endian words
    carry(t); carry(t); ripple(t);
    fe s = t; s.v[0] += 19; ripple(s);
    uint c = s.v[9] >> 25; s.v[9] &= 0x1ffffff;
    fe r; for (int i = 0; i < 10; i++) r.v[i] = c ? s.v[i] : t.v[i];
    w[0] = r.v[0] | r.v[1] << 26;      w[1] = r.v[1] >> 6 | r.v[2] << 19;
    w[2] = r.v[2] >> 13 | r.v[3] << 13; w[3] = r.v[3] >> 19 | r.v[4] << 6;
    w[4] = r.v[5] | r.v[6] << 25;      w[5] = r.v[6] >> 7 | r.v[7] << 19;
    w[6] = r.v[7] >> 13 | r.v[8] << 12; w[7] = r.v[8] >> 20 | r.v[9] << 6;
}

constant uint K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
constant uint IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

#define ROR(x, n) rotate((x), 32u - (n))
#define S0(x) (ROR(x, 2) ^ ROR(x, 13) ^ ROR(x, 22))
#define S1(x) (ROR(x, 6) ^ ROR(x, 11) ^ ROR(x, 25))
#define s0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define s1(x) (ROR(x, 17) ^ ROR(x, 19) ^ ((x) >> 10))
#define RND(a, b, c, d, e, f, g, h, kw) { uint t1 = h + S1(e) + (g ^ (e & (f ^ g))) + (kw); d += t1; h = t1 + S0(a) + ((a & b) | (c & (a | b))); }
#define R8(i, KW) RND(A, B, C, D, E, F, G_, H, KW(i)) RND(H, A, B, C, D, E, F, G_, KW(i + 1)) RND(G_, H, A, B, C, D, E, F, KW(i + 2)) \
    RND(F, G_, H, A, B, C, D, E, KW(i + 3)) RND(E, F, G_, H, A, B, C, D, KW(i + 4)) RND(D, E, F, G_, H, A, B, C, KW(i + 5)) \
    RND(C, D, E, F, G_, H, A, B, KW(i + 6)) RND(B, C, D, E, F, G_, H, A, KW(i + 7))
#define WX(t) (w[(t) & 15] += s1(w[((t) - 2) & 15]) + w[((t) - 7) & 15] + s0(w[((t) - 15) & 15]))
#define KW0(t) (K[t] + w[t])
#define KWX(t) (K[t] + WX(t))
#define KWP(t) (kw[t])
#define LOAD uint A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G_ = h[6], H = h[7];
#define STORE h[0] += A; h[1] += B; h[2] += C; h[3] += D; h[4] += E; h[5] += F; h[6] += G_; h[7] += H;
inline void compress(thread uint *h, thread uint *w) {
    LOAD
    R8(0, KW0) R8(8, KW0) R8(16, KWX) R8(24, KWX) R8(32, KWX) R8(40, KWX) R8(48, KWX) R8(56, KWX)
    STORE
}
inline void compress_pad(thread uint *h, constant uint *kw) {
    LOAD
    R8(0, KWP) R8(8, KWP) R8(16, KWP) R8(24, KWP) R8(32, KWP) R8(40, KWP) R8(48, KWP) R8(56, KWP)
    STORE
}

// Compare the complete canonical encoding. Loose limbs can represent zero
// even when none of the individual limbs is zero.
inline bool field_equals_small(fe x, uint expected) {
    uint w[8];
    tobytes(x, w);
    uint different = w[0] ^ expected;
    UNROLL for (int i = 1; i < 8; i++) different |= w[i];
    return different == 0;
}

constant uint invalidBatch = 0xffffffffu;

kernel void walk(device uint *st [[buffer(0)]], constant Params &p [[buffer(1)]],
                 device atomic_uint *hits [[buffer(2)]], device uint *dbg [[buffer(3)]],
                 constant uint &launch [[buffer(4)]], device uint *ub [[buffer(5)]],
                 device uint *progress [[buffer(6)]], uint tid [[thread_position_in_grid]]) {
    uint T = p.T;
    if (tid >= T) return;
    fe X, Y, Z, Tt, qyx, qymx, qxy2d;
    UNROLL for (int i = 0; i < 10; i++) {
        X.v[i] = st[i * T + tid]; Y.v[i] = st[(10 + i) * T + tid];
        Z.v[i] = st[(20 + i) * T + tid]; Tt.v[i] = st[(30 + i) * T + tid];
        qyx.v[i] = p.qyx[i]; qymx.v[i] = p.qymx[i]; qxy2d.v[i] = p.qxy2d[i];
    }
    fe num[G], den[G], pre[G];
    fe zProduct = Z;
    fe acc; for (int i = 0; i < 10; i++) acc.v[i] = i == 0;
    for (int j = 0; j < G; j++) {
        num[j] = add(Z, Y); den[j] = sub(Z, Y); pre[j] = acc; acc = mul(acc, den[j]);
        fe a = mul(sub(Y, X), qymx), b = mul(add(Y, X), qyx), c = mul(Tt, qxy2d), d = add(Z, Z);
        fe e = sub(b, a), f = sub(d, c), g = add(d, c), h = add(b, a);
        X = mul(e, f); Y = mul(g, h); Z = mul(f, g); Tt = mul(e, h);
        zProduct = mul(zProduct, Z);
    }
    UNROLL for (int i = 0; i < 10; i++) {
        st[i * T + tid] = X.v[i]; st[(10 + i) * T + tid] = Y.v[i];
        st[(20 + i) * T + tid] = Z.v[i]; st[(30 + i) * T + tid] = Tt.v[i];
    }
    fe inv = invert(acc);
    // One writer per lane. Reject an earlier failure, a missing dispatch, a
    // zero projective scale (including the next state), or an invalid inverse.
    // Still initialize every output word. No invalid lane can be reported.
    bool valid = progress[tid] == launch && !field_equals_small(zProduct, 0u)
                 && field_equals_small(mul(acc, inv), 1u);
    progress[tid] = valid ? launch + 1u : invalidBatch;
    for (int j = G - 1; j >= 0; j--) {
        fe u = mul(num[j], mul(inv, pre[j]));
        inv = mul(inv, den[j]);
        uint w[16], h[8];
        tobytes(u, w);
        if (launch == 0 && j == 0 && tid < 4) for (int i = 0; i < 8; i++) dbg[tid * 8 + i] = w[i];
        UNROLL for (int i = 0; i < 8; i++) ub[(j * 8 + i) * T + tid] = w[i];
    }
}

kernel void hash(constant Params &p [[buffer(1)]], device atomic_uint *hits [[buffer(2)]],
                 constant uint &launch [[buffer(4)]], device const uint *ub [[buffer(5)]],
                 device const uint *progress [[buffer(6)]], uint gid [[thread_position_in_grid]]) {
    uint T = p.T, tid = gid % T, j = gid / T;
    if (progress[tid] == invalidBatch) return;
    uint w[16], h[8];
    UNROLL for (int i = 0; i < 8; i++) { uint x = ub[(j * 8 + i) * T + tid]; w[i] = (x >> 24) | ((x >> 8) & 0xff00) | ((x << 8) & 0xff0000) | (x << 24); w[8 + i] = p.ed[i]; h[i] = IV[i]; }
    compress(h, w);
    compress_pad(h, p.kwpad);
    w[0] = p.nh0; w[1] = p.nh1; w[2] = p.nh89 | h[0] >> 16;
    w[3] = h[0] << 16 | h[1] >> 16; w[4] = h[1] << 16 | h[2] >> 16; w[5] = h[2] << 16 | h[3] >> 16;
    w[6] = h[3] << 16 | 0x8000; UNROLL for (int i = 7; i < 15; i++) w[i] = 0; w[15] = 208;
    UNROLL for (int i = 0; i < 8; i++) h[i] = IV[i];
    compress(h, w);
    bool ok = true;
    UNROLL for (int i = 0; i < 4; i++) ok = ok && ((h[i] & p.mask[i]) == p.pat[i]);
    if (ok) {
        uint n = atomic_fetch_add_explicit(&hits[0], 1u, memory_order_relaxed);
        if (n < 4096) { device uint *o = (device uint *)hits + 1 + 3 * n; o[0] = tid; o[1] = launch; o[2] = j; }
    }
}
