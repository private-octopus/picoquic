# AES-GCM with haberdashery

[haberdashery](https://github.com/facebookincubator/haberdashery) provides
AES-GCM in assembly, with one implementation per CPU micro-architecture.
picoquic can use it for the AEAD of the `TLS_AES_128_GCM_SHA256` and
`TLS_AES_256_GCM_SHA384` suites, which protect every QUIC packet of those
suites, Initial packets included.

It is opt-in at build time, and used at run time only if the CPU has a
matching implementation. Otherwise picoquic keeps the AES-GCM of the
provider loaded before (OpenSSL, minicrypto or MbedTLS).

## What it covers

* AES-128-GCM and AES-256-GCM packet protection.
* Not ChaCha20-Poly1305 or AEGIS, not header protection (the AES-CTR and
  AES-ECB ciphers of the provider loaded before are kept), not the TLS
  handshake.
* Linux on x86_64 and aarch64 only: the assembly uses ELF directives and
  the System V calling convention. On other platforms `WITH_HABERDASHERY`
  prints a warning and picoquic builds without it.

## Building

Fetch haberdashery at the pinned commit (`PICOQUIC_FETCH_HABERDASHERY_TAG`):

~~~
cmake -S . -B build -DWITH_HABERDASHERY=ON -DPICOQUIC_FETCH_HABERDASHERY=ON
cmake --build build
~~~

Or install haberdashery first and let `find_package(haberdashery CONFIG)`
find it, through `CMAKE_PREFIX_PATH` or `haberdashery_DIR`:

~~~
cmake -S haberdashery -B haberdashery/build -DCMAKE_INSTALL_PREFIX=/opt/haberdashery
cmake --build haberdashery/build && cmake --install haberdashery/build
cmake -S . -B build -DWITH_HABERDASHERY=ON -DCMAKE_PREFIX_PATH=/opt/haberdashery
~~~

On aarch64, haberdashery assembles with `-march=armv9-a`, which needs GCC 12
or later, or a recent Clang.

The option defines `PICOQUIC_WITH_HABERDASHERY`. An installed picoquic built
this way needs haberdashery to be found by its users as well.

## Which implementation runs

At load, picoquic runs each implementation's CPU check and uses the first
that passes, in this order:

| Implementation | CPUs | AES-128-GCM | AES-256-GCM |
|---|---|---|---|
| sapphirerapids | Intel Xeon Sapphire Rapids and later (first choice on Intel) | yes | no code |
| zen4 | AMD Zen 4 and Zen 5 (first choice on AMD) | yes | no code |
| tigerlake | Intel Tiger Lake | yes | not used |
| skylakex | Intel AVX-512 CPUs: Skylake-SP, Cascade Lake, Ice Lake | yes | not used |
| broadwell | x86_64 with AVX2, AES-NI, PCLMULQDQ, BMI2 and ADX: Intel Broadwell and later, AMD Zen 1 and later | yes | only without AVX-512 |
| neoversev2 | Arm with AES, SHA3, SVE2 and SVE2-SHA3: Neoverse V2 (AWS Graviton4, NVIDIA Grace, Google Axion) | yes | yes |

On x86_64 CPUs with AVX-512, AES-256-GCM stays with OpenSSL: OpenSSL 3.5
is faster than haberdashery's AVX-512 AES-256 code on full-size packets.
Arm CPUs without SHA3 and SVE2, such as Neoverse N1 (Ampere Altra, AWS
Graviton2), Neoverse V1 (AWS Graviton3) and AmpereOne, have no
implementation. Virtual machines that hide CPU flags may get a lower
implementation or none.

The choice is logged with the crypto provider versions, e.g.
`haberdashery AES-128-GCM: zen4, AES-256-GCM: not used`.

## Turning it off

`picoquic_tls_api_reset(TLS_API_INIT_FLAGS_NO_HABERDASHERY)` reloads the
providers without haberdashery. An application that registers its own
AES-GCM suite with `picoquic_register_ciphersuite()` after
`picoquic_tls_api_init()` replaces haberdashery's: the last registration of
a suite wins.

## When it helps

Measured in December 2026 with OpenSSL 3.5.10, one VM per CPU type.

CPU time per packet, AES-128-GCM encryption plus header protection,
OpenSSL then haberdashery (lower is better; decryption is similar):

| CPU | Implementation | 1350-byte packet | 64-byte packet |
|---|---|---|---|
| AMD Zen 3 (EPYC 7J13) | broadwell | 513 → 447 ns (−13%) | 206 → 112 ns (−46%) |
| AMD Zen 4 (EPYC 9J14) | zen4 | 297 → 232 ns (−22%) | 150 → 76 ns (−49%) |
| AMD Zen 5 (EPYC 9J45) | zen4 | 203 → 160 ns (−21%) | 117 → 60 ns (−49%) |
| Intel Ice Lake (Xeon 8358) | skylakex | 343 → 292 ns (−15%) | 177 → 94 ns (−47%) |
| Intel Sapphire Rapids (Xeon 8488C) | sapphirerapids | 219 → 189 ns (−14%) | 127 → 69 ns (−46%) |
| AWS Graviton4 (Neoverse V2) | neoversev2 | 378 → 326 ns (−14%) | 160 → 105 ns (−34%) |

Transfer throughput, `aegisperf` in-process transfer of 32 MB, median of
5 runs, haberdashery off then on (higher is better):

| CPU | AES-128-GCM | AES-256-GCM |
|---|---|---|
| AMD Zen 3 | 227 → 246 MB/s (+8%) | 225 → 241 MB/s (+7%) |
| AMD Zen 4 | 283 → 302 MB/s (+7%) | OpenSSL kept |
| AMD Zen 5 | 397 → 421 MB/s (+6%) | OpenSSL kept |
| Intel Ice Lake | 270 → 281 MB/s (+4%) | OpenSSL kept |
| Intel Sapphire Rapids | 316 → 334 MB/s (+6%) | OpenSSL kept |
| AWS Graviton4 | 342 → 373 MB/s (+9%) | 337 → 362 MB/s (+7%) |

In short:

* AES-GCM costs less on every CPU above, most for small packets, where
  OpenSSL's cost per call dominates.
* End to end the gain is a few percent, because AES-GCM is only part of
  the cost of a packet. It is larger where the application spends little
  else per packet.
* Header protection stays with OpenSSL; it is now a large part of the
  remaining cost of small packets.
* Not measured: Intel Skylake-SP, Cascade Lake and Tiger Lake.

## Measuring

`aegisperf --haberdashery off|best|<implementation>` runs the AEAD benchmark
and the in-process transfer without haberdashery, with the best
implementation, or with a given one.
