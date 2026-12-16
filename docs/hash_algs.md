# Hash Algorithms

A reference comparison of common hash algorithms.  Speeds are approximate,
single-threaded, and vary by CPU (e.g. SHA-NI).

| Algorithm | Family | Output | Collision security | Approx. speed | Released |
| --- | --- | --- | --- | --- | --- |
| SHA-224 | SHA-2 (MD) | 224 bits | 112 bits | ~2–2.5 GB/s | 2004 |
| SHA-512/224 | SHA-2 (MD) | 224 bits | 112 bits | ~0.7–1.2 GB/s | 2012 |
| SHA-256 | SHA-2 (MD) | 256 bits | 128 bits | ~2–2.5 GB/s | 2001 |
| SHA-512/256 | SHA-2 (MD) | 256 bits | 128 bits | ~0.7–1.2 GB/s | 2012 |
| SHA-384 | SHA-2 (MD) | 384 bits | 192 bits | ~0.7–1.2 GB/s | 2001 |
| SHA-512 | SHA-2 (MD) | 512 bits | 256 bits | ~0.7–1.2 GB/s | 2001 |
| SHA3-224 | SHA-3 (sponge) | 224 bits | 112 bits | ~0.6–0.8 GB/s | 2015 |
| SHA3-256 | SHA-3 (sponge) | 256 bits | 128 bits | ~0.6–0.8 GB/s | 2015 |
| SHA3-384 | SHA-3 (sponge) | 384 bits | 192 bits | ~0.4–0.6 GB/s | 2015 |
| SHA3-512 | SHA-3 (sponge) | 512 bits | 256 bits | ~0.3–0.4 GB/s | 2015 |
| SHAKE128 | SHA-3 (sponge/XOF) | arbitrary | ≤128 bits | ~0.7–0.9 GB/s | 2015 |
| SHAKE256 | SHA-3 (sponge/XOF) | arbitrary | ≤256 bits | ~0.6–0.8 GB/s | 2015 |
| BLAKE2s | BLAKE2 (HAIFA) | 1–32 B (typ. 256) | 128 bits (full) | ~0.8–1.5 GB/s | 2012 |
| BLAKE2b | BLAKE2 (HAIFA) | 1–64 B (typ. 512) | 256 bits (full) | ~1–2 GB/s | 2012 |
| BLAKE3 | BLAKE3 (tree) | arbitrary (def. 256) | 128 bits (target) | ~3–6 GB/s single-thread; much higher multi-thread | 2020 |
