
#### Windows: in-process steady state (median of repetitions; min-max in brackets)

| Mode | Operation | Size | M09 MiB/s | M10 MiB/s | M10 median ms (min-max) | Reps | Factor | M10 allocated MiB |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| 2 (DCL-128 + AES-GCM) | encrypt | 64 KiB | 0.78 | 23.73 | 2.63 (2.33-4.01) | 21 | 30.4x | 0.1 |
| 2 (DCL-128 + AES-GCM) | decrypt | 64 KiB | 0.80 | 21.05 | 2.97 (2.30-4.55) | 21 | 26.4x | 0.1 |
| 2 (DCL-128 + AES-GCM) | encrypt | 1 MiB | 0.78 | 28.23 | 35.42 (32.29-41.61) | 21 | 36.0x | 1.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 1 MiB | 0.79 | 96.21 | 10.39 (9.21-17.77) | 21 | 122.0x | 1.6 |
| 2 (DCL-128 + AES-GCM) | encrypt | 10 MiB | 0.70 | 30.02 | 333.15 (274.71-464.67) | 21 | 42.6x | 10.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 10 MiB | 0.79 | 123.92 | 80.70 (76.13-86.89) | 21 | 157.3x | 10.6 |
| 2 (DCL-128 + AES-GCM) | encrypt | 64 MiB | not measured | 32.51 | 1968.58 (1877.99-2021.42) | 6 | - | 128.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 64 MiB | not measured | 121.23 | 527.90 (476.81-590.09) | 21 | - | 192.9 |
| 1 (AES-GCM only) | encrypt | 64 KiB | 5208.33 | 3531.07 | 0.02 (0.02-0.40) | 21 | same code | 0.1 |
| 1 (AES-GCM only) | decrypt | 64 KiB | 4401.41 | 2880.18 | 0.02 (0.02-0.03) | 21 | same code | 0.1 |
| 1 (AES-GCM only) | encrypt | 1 MiB | 4670.72 | 2913.75 | 0.34 (0.26-0.82) | 21 | same code | 1.0 |
| 1 (AES-GCM only) | decrypt | 1 MiB | 3181.67 | 2341.92 | 0.43 (0.35-1.60) | 21 | same code | 1.0 |
| 1 (AES-GCM only) | encrypt | 10 MiB | 2858.86 | 2461.05 | 4.06 (3.62-5.06) | 21 | same code | 10.0 |
| 1 (AES-GCM only) | decrypt | 10 MiB | 2187.47 | 1736.65 | 5.76 (5.06-7.72) | 21 | same code | 10.0 |
| 1 (AES-GCM only) | encrypt | 64 MiB | not measured | 3048.26 | 21.00 (19.35-30.43) | 21 | - | 128.0 |
| 1 (AES-GCM only) | decrypt | 64 MiB | not measured | 3968.72 | 16.13 (14.94-21.49) | 21 | - | 128.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 64 KiB | 502.41 | 334.76 | 0.19 (0.17-0.22) | 21 | same code | 0.1 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 64 KiB | 494.85 | 313.44 | 0.20 (0.19-0.33) | 21 | same code | 0.1 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 1 MiB | 467.09 | 371.47 | 2.69 (2.44-3.06) | 21 | same code | 1.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 1 MiB | 448.07 | 390.50 | 2.56 (2.39-2.96) | 21 | same code | 1.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 10 MiB | 459.19 | 396.21 | 25.24 (23.19-31.95) | 21 | same code | 10.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 10 MiB | 435.02 | 373.90 | 26.74 (25.07-29.23) | 21 | same code | 10.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 64 MiB | not measured | 445.51 | 143.65 (136.27-160.70) | 21 | - | 128.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 64 MiB | not measured | 426.60 | 150.02 (135.06-170.81) | 21 | - | 128.0 |

#### Windows: fixed cost, first call and whole CLI process (64 MiB)

| Measurement | Mode | Operation | M09 median ms | M10 median ms | M09 peak working set MiB | M10 peak working set MiB |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| cli_process 64 MiB | 1 | decrypt | 209.4723 | 230.3050 | 281 | 217 |
| cli_process 64 MiB | 1 | encrypt | 193.0711 | 233.7080 | 217 | 217 |
| cli_process 64 MiB | 2 | decrypt | 97000.8390 | 979.3005 | 282 | 287 |
| cli_process 64 MiB | 2 | encrypt | 89064.0814 | 2387.5923 | 217 | 219 |
| cold_first_call | 2 | decrypt | 9.5431 | 7.8869 | - | - |
| cold_first_call | 2 | encrypt | 31.6821 | 37.2557 | - | - |
| fixed_cost_0_bytes | 1 | decrypt | 0.0020 | 0.0016 | - | - |
| fixed_cost_0_bytes | 1 | encrypt | 0.0021 | 0.0018 | - | - |
| fixed_cost_0_bytes | 2 | decrypt | 0.3187 | 0.3715 | - | - |
| fixed_cost_0_bytes | 2 | encrypt | 0.3432 | 0.4383 | - | - |

#### Linux: in-process steady state (median of repetitions; min-max in brackets)

| Mode | Operation | Size | M09 MiB/s | M10 MiB/s | M10 median ms (min-max) | Reps | Factor | M10 allocated MiB |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| 2 (DCL-128 + AES-GCM) | encrypt | 64 KiB | 0.65 | 29.30 | 2.13 (2.06-2.33) | 21 | 44.9x | 0.1 |
| 2 (DCL-128 + AES-GCM) | decrypt | 64 KiB | 0.66 | 28.36 | 2.20 (2.15-2.41) | 21 | 43.0x | 0.1 |
| 2 (DCL-128 + AES-GCM) | encrypt | 1 MiB | 0.68 | 34.68 | 28.84 (27.78-30.45) | 21 | 51.3x | 1.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 1 MiB | 0.73 | 123.44 | 8.10 (7.22-8.90) | 21 | 170.0x | 1.5 |
| 2 (DCL-128 + AES-GCM) | encrypt | 10 MiB | 0.74 | 34.59 | 289.14 (281.88-301.35) | 21 | 46.9x | 10.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 10 MiB | 0.78 | 115.96 | 86.23 (72.94-94.45) | 21 | 149.7x | 10.6 |
| 2 (DCL-128 + AES-GCM) | encrypt | 64 MiB | not measured | 32.50 | 1969.32 (1812.38-2038.73) | 10 | - | 128.0 |
| 2 (DCL-128 + AES-GCM) | decrypt | 64 MiB | not measured | 126.26 | 506.88 (480.48-546.64) | 21 | - | 192.9 |
| 1 (AES-GCM only) | encrypt | 64 KiB | 2104.38 | 3125.00 | 0.02 (0.02-0.28) | 21 | same code | 0.1 |
| 1 (AES-GCM only) | decrypt | 64 KiB | 2615.06 | 2990.43 | 0.02 (0.02-0.04) | 21 | same code | 0.1 |
| 1 (AES-GCM only) | encrypt | 1 MiB | 2668.80 | 2339.73 | 0.43 (0.25-1.01) | 21 | same code | 1.0 |
| 1 (AES-GCM only) | decrypt | 1 MiB | 2678.09 | 3002.10 | 0.33 (0.30-0.80) | 21 | same code | 1.0 |
| 1 (AES-GCM only) | encrypt | 10 MiB | 1764.20 | 2065.39 | 4.84 (4.08-8.15) | 21 | same code | 10.0 |
| 1 (AES-GCM only) | decrypt | 10 MiB | 1605.39 | 1380.26 | 7.25 (5.42-9.23) | 21 | same code | 10.0 |
| 1 (AES-GCM only) | encrypt | 64 MiB | not measured | 2799.38 | 22.86 (21.40-53.12) | 21 | - | 128.0 |
| 1 (AES-GCM only) | decrypt | 64 MiB | not measured | 3522.21 | 18.17 (16.84-21.81) | 21 | - | 128.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 64 KiB | 1488.10 | 1740.95 | 0.04 (0.03-0.04) | 21 | same code | 0.1 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 64 KiB | 1488.10 | 1689.19 | 0.04 (0.03-0.04) | 21 | same code | 0.1 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 1 MiB | 1591.09 | 1827.82 | 0.55 (0.50-1.57) | 21 | same code | 1.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 1 MiB | 1540.36 | 1697.22 | 0.59 (0.53-0.98) | 21 | same code | 1.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 10 MiB | 1396.88 | 1401.99 | 7.13 (6.42-11.31) | 21 | same code | 10.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 10 MiB | 1277.27 | 1195.39 | 8.37 (7.58-11.87) | 21 | same code | 10.0 |
| 1 (ChaCha20-Poly1305 only) | encrypt | 64 MiB | not measured | 1678.26 | 38.13 (36.80-71.47) | 21 | - | 128.0 |
| 1 (ChaCha20-Poly1305 only) | decrypt | 64 MiB | not measured | 1882.75 | 33.99 (32.42-37.38) | 21 | - | 128.0 |

#### Linux: fixed cost, first call and whole CLI process (64 MiB)

| Measurement | Mode | Operation | M09 median ms | M10 median ms | M09 peak working set MiB | M10 peak working set MiB |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| cli_process 64 MiB | 1 | decrypt | 198.9027 | 172.7590 | 295 | 231 |
| cli_process 64 MiB | 1 | encrypt | 167.0521 | 182.1366 | 230 | 230 |
| cli_process 64 MiB | 2 | decrypt | not measured | 966.2511 | - | 301 |
| cli_process 64 MiB | 2 | encrypt | not measured | 2198.8404 | - | 232 |
| cold_first_call | 2 | decrypt | 12.6018 | 6.6418 | - | - |
| cold_first_call | 2 | encrypt | 35.3604 | 23.3704 | - | - |
| fixed_cost_0_bytes | 1 | decrypt | 0.0051 | 0.0034 | - | - |
| fixed_cost_0_bytes | 1 | encrypt | 0.0068 | 0.0046 | - | - |
| fixed_cost_0_bytes | 2 | decrypt | 0.4676 | 0.3672 | - | - |
| fixed_cost_0_bytes | 2 | encrypt | 0.5905 | 0.3936 | - | - |

#### Windows: CBC decryption of 10 MiB by worker count (DecryptBlocks only)

| Workers | Median ms | ns per block | Speed-up |
| ---: | ---: | ---: | ---: |
| 1 | 274.5 | 418.8 | 1.00x |
| 2 | 144.7 | 220.8 | 1.90x |
| 3 | 103.5 | 157.9 | 2.65x |
| 4 | 78.8 | 120.3 | 3.48x |
| 5 | 63.9 | 97.5 | 4.30x |
| 6 | 58.8 | 89.7 | 4.67x |
| 7 | 67.6 | 103.1 | 4.06x |
| 8 | 60.9 | 92.9 | 4.51x |
| 9 | 58.2 | 88.8 | 4.72x |
| 10 | 53.7 | 82.0 | 5.11x |
| 11 | 53.2 | 81.1 | 5.16x |
| 12 | 53.9 | 82.3 | 5.09x |
| 13 | 47.1 | 71.8 | 5.83x |
| 14 | 47.1 | 71.8 | 5.83x |
| 15 | 45.1 | 68.9 | 6.08x |
| 16 | 41.1 | 62.7 | 6.68x |
| 17 | 40.3 | 61.5 | 6.81x |
| 18 | 38.6 | 58.9 | 7.12x |
| 19 | 40.9 | 62.4 | 6.71x |
| 20 | 41.1 | 62.7 | 6.67x |

#### Windows: single operations (ns per call or per block)

| Measurement | ns |
| :--- | ---: |
| mixcolumns_vector_or_default | 22.4 |
| mixcolumns_scalar | 57.8 |
| mixcolumns_reference_gf256_multiply | 859.6 |
| pipeline_forward | 395.8 |
| pipeline_inverse | 400.7 |

#### Linux: CBC decryption of 10 MiB by worker count (DecryptBlocks only)

| Workers | Median ms | ns per block | Speed-up |
| ---: | ---: | ---: | ---: |
| 1 | 293.9 | 448.4 | 1.00x |
| 2 | 182.6 | 278.6 | 1.61x |
| 3 | 124.6 | 190.1 | 2.36x |
| 4 | 113.9 | 173.8 | 2.58x |
| 5 | 86.8 | 132.4 | 3.39x |
| 6 | 75.9 | 115.8 | 3.87x |
| 7 | 81.1 | 123.7 | 3.63x |
| 8 | 74.8 | 114.1 | 3.93x |
| 9 | 73.1 | 111.5 | 4.02x |
| 10 | 70.3 | 107.3 | 4.18x |
| 11 | 64.3 | 98.1 | 4.57x |
| 12 | 62.1 | 94.7 | 4.74x |
| 13 | 58.1 | 88.7 | 5.06x |
| 14 | 55.6 | 84.8 | 5.29x |
| 15 | 53.8 | 82.1 | 5.46x |
| 16 | 49.3 | 75.3 | 5.95x |
| 17 | 48.6 | 74.2 | 6.04x |
| 18 | 46.1 | 70.3 | 6.38x |
| 19 | 48.1 | 73.4 | 6.11x |
| 20 | 52.8 | 80.5 | 5.57x |

#### Linux: single operations (ns per call or per block)

| Measurement | ns |
| :--- | ---: |
| mixcolumns_vector_or_default | 21.4 |
| mixcolumns_scalar | 59.9 |
| mixcolumns_reference_gf256_multiply | 845.3 |
| pipeline_forward | 452.4 |
| pipeline_inverse | 419.7 |
