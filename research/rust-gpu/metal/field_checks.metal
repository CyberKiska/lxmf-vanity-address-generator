// Compiled only by audit_metal.py after the original field helpers and a
// constant table of 33 public limb pairs. Reuse the audit readback layout.
kernel void walk(device uint *dbg [[buffer(3)]], constant uint &launch [[buffer(4)]],
                 device uint *out [[buffer(5)]], device uint *progress [[buffer(6)]],
                 uint t [[thread_position_in_grid]]) {
    fe x, y;
    for (int i = 0; i < 10; i++) {
        x.v[i] = pairs[t][i];
        y.v[i] = pairs[t][10 + i];
    }
    fe v[8] = {x, y, add(x, y), sub(x, y), sub(y, x), mul(x, y), mul(x, x), invert(y)};
    for (uint j = 0; j < 8; j++) {
        uint w[8];
        tobytes(v[j], w);
        for (uint i = 0; i < 8; i++) {
            out[(j * 8 + i) * 33 + t] = w[i];
            if (t < 4 && j == 0) dbg[t * 8 + i] = w[i];
        }
    }
    progress[t] = launch + 1;
}

kernel void hash(uint t [[thread_position_in_grid]]) {}
