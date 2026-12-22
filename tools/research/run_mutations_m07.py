#!/usr/bin/env python3
"""Focused mutation tests for the M07 code: DclKeySchedule, the CBC engine (DclCbcEngine), the inner layers, the envelope (header, policy, core, AEAD wrappers). Standard library only.

Usage:  python -I run_mutations_m07.py <repo-root> <work-dir> <dotnet-executable> [results-file] [--workers N] [--check]

Pattern (as run_mutations_m06): the real repository is never modified. The script copies ONLY src/DCL.Cryptography and tests/DCL.Cryptography.Tests
(without bin, obj, TestResults, .git) into up to N isolated trees, builds an unmutated tree and requires the DEFAULT suite to be green (baseline; the
DCL_RUN_M07_LARGE tests are not enabled), then for every mutation applies the edit(s) (each old text must occur EXACTLY once in the copy), runs
`dotnet build -c Release` and `dotnet test -c Release --no-build` from tests/DCL.Cryptography.Tests of the copy, and restores the file(s).
DETECTED = the mutant builds, the run really executed (a 'total:' line) and at least one test failed (the failing tests are recorded).
BUILD-ERROR / INVALID-RUN / TIMEOUT / NOT-APPLIED are never counted as detected. A survivor is only EQUIVALENT if listed in EQUIVALENT with a written argument;
every other survivor is a TEST GAP. --check only verifies that every edit applies exactly once. MUT_ONLY=K01,E03 restricts the run.
Each mutation carries the test file expected to detect it ('expected'); the result line records the tests that actually failed.
"""
import os, re, shutil, subprocess, sys, threading, time, queue

D = "src\\DCL.Cryptography\\"
KS = D + "KeyManagement\\DclKeySchedule.cs"
CE = D + "Encryption\\DclCbcEngine.cs"
EC = D + "Encryption\\EnvelopeCore.cs"
EH = D + "Encryption\\EnvelopeHeader.cs"
IL = D + "Encryption\\IInnerLayer.cs"
PO = D + "Encryption\\DecryptionPolicy.cs"
AC = D + "Encryption\\AeadCipher.cs"
EX = D + "Encryption\\EnvelopeExceptions.cs"
EL = D + "Encryption\\EnvelopeLimits.cs"

T_KS, T_CBC, T_ENV, T_SPY, T_ZERO, T_AEAD, T_VEC = "KeyScheduleTests", "CbcEngineTests", "EnvelopeTests", "EnvelopeSpyTests", "EnvelopeZeroizationTests", "AeadWrapperTests", "M07Vectors via EnvelopeTests"

MUTATIONS = []


def M(mid, desc, expected, rel, old, new):
    MUTATIONS.append((mid, desc, expected, [(rel, old, new)]))


def MM(mid, desc, expected, edits):
    MUTATIONS.append((mid, desc, expected, edits))


# ---------------------------------------------------------------- key schedule (K)
M("K01", "K_A label last char changed", T_KS, KS, '"DCL-128/v1/aead"u8', '"DCL-128/v1/aeaD"u8')
M("K02", "K_T label last char changed", T_KS, KS, '"DCL-128/v1/transform"u8', '"DCL-128/v1/transforM"u8')
M("K03", "round-keys label last char changed", T_KS, KS, '"DCL-128/v1/roundkeys"u8', '"DCL-128/v1/roundkeyS"u8')
M("K04", "IV label last char changed", T_KS, KS, '"DCL-128/v1/iv"u8', '"DCL-128/v1/iV"u8')
M("K05", "U16(k) little-endian", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[20..], (ushort)k);", "BinaryPrimitives.WriteUInt16LittleEndian(info[20..], (ushort)k);")
M("K06", "U16(n) little-endian in round keys", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[22..], (ushort)n);", "BinaryPrimitives.WriteUInt16LittleEndian(info[22..], (ushort)n);")
M("K07", "U16(n) little-endian in IV", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[13..], (ushort)n);", "BinaryPrimitives.WriteUInt16LittleEndian(info[13..], (ushort)n);")
M("K08", "k omitted from the round-key info", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[20..], (ushort)k);", "_ = k;")
M("K09", "n omitted from the round-key info", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[22..], (ushort)n);", "_ = n;")
M("K10", "n omitted from the IV info", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[13..], (ushort)n);", "_ = n;")
M("K11", "round key = LAST 16 of 32 expanded bytes", T_KS, KS, "HKDF.Expand(HashAlgorithmName.SHA256, transformKey, roundKeys.Slice(k * RoundKeyLength, RoundKeyLength), info);",
  "{ var t32 = new byte[32]; HKDF.Expand(HashAlgorithmName.SHA256, transformKey, t32, info); t32.AsSpan(16).CopyTo(roundKeys.Slice(k * RoundKeyLength, RoundKeyLength)); }")
M("K12", "IV = LAST 16 of 32 expanded bytes", T_KS, KS, "HKDF.Expand(HashAlgorithmName.SHA256, transformKey, iv16, info);",
  "{ var t32 = new byte[32]; HKDF.Expand(HashAlgorithmName.SHA256, transformKey, t32, info); t32.AsSpan(16).CopyTo(iv16); }")
M("K13", "K_A = LAST 32 of 64 derived bytes", T_KS, KS, "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, info);",
  "{ var t64 = new byte[64]; HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, t64, salt, info); t64.AsSpan(32).CopyTo(key32); }")
M("K14", "K_T = LAST 32 of 64 derived bytes", T_KS, KS, "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, TransformLabel);",
  "{ var t64 = new byte[64]; HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, t64, salt, TransformLabel); t64.AsSpan(32).CopyTo(key32); }")
M("K15", "round keys expanded from MK instead of K_T", T_VEC, IL, "DclKeySchedule.DeriveRoundKeys(transformKey, n,", "DclKeySchedule.DeriveRoundKeys(masterKey, n,")
M("K16", "IV expanded from MK instead of K_T", T_VEC, IL, "DclKeySchedule.DeriveIv(transformKey, n, iv);", "DclKeySchedule.DeriveIv(masterKey, n, iv);")
M("K17", "AEAD label reused for K_T", T_KS, KS, "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, TransformLabel);", "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, AeadLabel);")
M("K18", "K_A derived without salt", T_KS, KS, "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, info);", "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, ReadOnlySpan<byte>.Empty, info);")
M("K19", "K_T derived without salt", T_KS, KS, "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, TransformLabel);", "HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, ReadOnlySpan<byte>.Empty, TransformLabel);")
M("K20", "mode and aeadId bytes swapped in the K_A info", T_KS, KS, "info[15] = mode;\n        info[16] = aeadId;", "info[15] = aeadId;\n        info[16] = mode;")
M("K21", "mode byte omitted from the K_A info", T_KS, KS, "info[15] = mode;", "_ = mode;")
M("K22", "aeadId byte omitted from the K_A info", T_KS, KS, "info[16] = aeadId;", "_ = aeadId;")
M("K23", "MaxRoundKeys 256 -> 257", T_KS, KS, "public const int MaxRoundKeys = 256;", "public const int MaxRoundKeys = 257;")
M("K24", "MaxRoundKeys 256 -> 255", T_KS, KS, "public const int MaxRoundKeys = 256;", "public const int MaxRoundKeys = 255;")
M("K25", "n lower bound 1 -> 0", T_KS, KS, "if (n is < 1 or > MaxRoundKeys)", "if (n is < 0 or > MaxRoundKeys)")
M("K26", "n lower bound 1 -> 2", T_KS, KS, "if (n is < 1 or > MaxRoundKeys)", "if (n is < 2 or > MaxRoundKeys)")
M("K27", "mode upper bound 2 -> 3", T_KS, KS, "if (mode is < 1 or > 2)", "if (mode is < 1 or > 3)")
M("K28", "mode lower bound 1 -> 0", T_KS, KS, "if (mode is < 1 or > 2)", "if (mode is < 0 or > 2)")
M("K29", "aeadId upper bound 2 -> 3", T_KS, KS, "if (aeadId is < 1 or > 2)", "if (aeadId is < 1 or > 3)")
M("K30", "aeadId lower bound 1 -> 0", T_KS, KS, "if (aeadId is < 1 or > 2)", "if (aeadId is < 0 or > 2)")
M("K31", "length check actual != expected -> actual < expected", T_KS, KS, "if (actual != expected)", "if (actual < expected)")
M("K32", "length check actual != expected -> actual > expected", T_KS, KS, "if (actual != expected)", "if (actual > expected)")
M("K33", "round-key buffer length check removed", T_KS, KS, "        RequireLength(roundKeys.Length, RoundKeyLength * n, nameof(roundKeys));\n", "")
M("K34", "IV buffer length check removed", T_KS, KS, "        RequireLength(iv16.Length, IvLength, nameof(iv16));\n", "")
M("K35", "K_T length check removed in DeriveRoundKeys", T_KS, KS, "        RequireLength(transformKey.Length, KeyLength, nameof(transformKey));\n        RequireCount(n);\n        RequireLength(roundKeys", "        RequireCount(n);\n        RequireLength(roundKeys")
M("K36", "K_T length check removed in DeriveIv", T_KS, KS, "        RequireLength(transformKey.Length, KeyLength, nameof(transformKey));\n        RequireCount(n);\n        RequireLength(iv16", "        RequireCount(n);\n        RequireLength(iv16")
M("K37", "master key length check removed in DeriveAeadKey", T_KS, KS, "        RequireLength(masterKey.Length, MasterKeyLength, nameof(masterKey));\n        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        if (mode",
  "        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        if (mode")
M("K38", "master key length check removed in DeriveTransformKey", T_KS, KS, "        RequireLength(masterKey.Length, MasterKeyLength, nameof(masterKey));\n        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        HKDF",
  "        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        HKDF")
M("K39", "salt length check removed in DeriveAeadKey", T_KS, KS, "        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        if (mode",
  "        RequireLength(key32.Length, KeyLength, nameof(key32));\n        if (mode")
M("K40", "salt length check removed in DeriveTransformKey", T_KS, KS, "        RequireLength(salt.Length, SaltLength, nameof(salt));\n        RequireLength(key32.Length, KeyLength, nameof(key32));\n        HKDF",
  "        RequireLength(key32.Length, KeyLength, nameof(key32));\n        HKDF")
M("K41", "output length check removed in DeriveAeadKey", T_KS, KS, "        RequireLength(key32.Length, KeyLength, nameof(key32));\n        if (mode", "        if (mode")
M("K42", "n written as a single byte in the round-key info (n = 256 wraps to 0)", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[22..], (ushort)n);", "BinaryPrimitives.WriteUInt16BigEndian(info[22..], (ushort)(byte)n);")
M("K43", "n written as a single byte in the IV info (n = 256 wraps to 0)", T_KS, KS, "BinaryPrimitives.WriteUInt16BigEndian(info[13..], (ushort)n);", "BinaryPrimitives.WriteUInt16BigEndian(info[13..], (ushort)(byte)n);")
M("K44", "RoundKeyLength 16 -> 17", T_KS, KS, "public const int RoundKeyLength = 16;", "public const int RoundKeyLength = 17;")
M("K45", "SaltLength 32 -> 31", T_KS, KS, "public const int SaltLength = 32;", "public const int SaltLength = 31;")

# ---------------------------------------------------------------- CBC engine (E)
ENC_HEAD = "iv.CopyTo(chain);\n            for (var i = 0; i < blocks; i++)\n            {\n                if (i % CancellationInterval == 0)\n                {\n                    checkpoint?.Invoke(i);\n                    cancellationToken.ThrowIfCancellationRequested();\n                }"
DEC_HEAD = "var blocks = payload.Length / BlockSize;\n            for (var i = 0; i < blocks; i++)\n            {\n                if (i % CancellationInterval == 0)\n                {\n                    checkpoint?.Invoke(i);\n                    cancellationToken.ThrowIfCancellationRequested();\n                }"
M("E01", "encrypt: IV not xored into the first block", T_CBC, CE, "Xor(block, chain);", "if (i > 0) { Xor(block, chain); }")
M("E02", "encrypt: chain starts at zero instead of the IV", T_CBC, CE, "iv.CopyTo(chain);", "chain.Clear();")
M("E03", "encrypt: chain never updated (always IV)", T_CBC, CE, "block.CopyTo(chain);", "_ = chain;")
M("E04", "decrypt: xor with the previous PLAINTEXT block", T_CBC, CE, "Xor(block, i == 0 ? iv : payload.Slice(offset - BlockSize, BlockSize));", "Xor(block, i == 0 ? iv : destination.Slice(offset - BlockSize, BlockSize));")
M("E05", "decrypt: first block xored with itself instead of the IV", T_CBC, CE, "Xor(block, i == 0 ? iv : payload.Slice(offset - BlockSize, BlockSize));", "Xor(block, i == 0 ? payload.Slice(0, BlockSize) : payload.Slice(offset - BlockSize, BlockSize));")
M("E06", "decrypt: IV not xored (first block left as inverse output)", T_CBC, CE, "Xor(block, i == 0 ? iv : payload.Slice(offset - BlockSize, BlockSize));", "if (i > 0) { Xor(block, payload.Slice(offset - BlockSize, BlockSize)); }")
M("E07", "padding length 0..15 (no padding block for a multiple of 16)", T_CBC, CE, "return ((plaintextLength / BlockSize) + 1) * BlockSize;", "return ((plaintextLength + BlockSize - 1) / BlockSize) * BlockSize;")
M("E08", "padding length 2..17 (one extra block)", T_CBC, CE, "return ((plaintextLength / BlockSize) + 1) * BlockSize;", "return ((plaintextLength / BlockSize) + 2) * BlockSize;")
M("E09", "pad byte value one too small (0..15)", T_CBC, CE, "block[remaining..].Fill((byte)(BlockSize - remaining));", "block[remaining..].Fill((byte)(BlockSize - remaining - 1));")
M("E10", "pad byte value always 16", T_CBC, CE, "block[remaining..].Fill((byte)(BlockSize - remaining));", "block[remaining..].Fill((byte)BlockSize);")
M("E11", "pad bytes filled with zero", T_CBC, CE, "block[remaining..].Fill((byte)(BlockSize - remaining));", "block[remaining..].Clear();")
M("E12", "PaddedLength cap off by one (>= instead of >)", T_CBC, CE, "plaintextLength is < 0 or > EnvelopeLimits.MaxPlaintextLength", "plaintextLength is < 0 or >= EnvelopeLimits.MaxPlaintextLength")
M("E13", "PaddedLength cap one too large", T_CBC, CE, "plaintextLength is < 0 or > EnvelopeLimits.MaxPlaintextLength", "plaintextLength is < 0 or > EnvelopeLimits.MaxPlaintextLength + 1")
M("E14", "PaddedLength rejects 0", T_CBC, CE, "plaintextLength is < 0 or > EnvelopeLimits.MaxPlaintextLength", "plaintextLength is < 1 or > EnvelopeLimits.MaxPlaintextLength")
M("E15", "PaddedLength accepts -1", T_CBC, CE, "plaintextLength is < 0 or > EnvelopeLimits.MaxPlaintextLength", "plaintextLength is < -1 or > EnvelopeLimits.MaxPlaintextLength")
M("E16", "padding check: bad range (pad 0 or >16) not rejected", T_CBC, CE, "var invalid = badRange | badBytes;", "var invalid = badBytes;")
M("E17", "padding check: every last byte accepted", T_CBC, CE, "var invalid = badRange | badBytes;", "var invalid = 0;")
M("E18", "padding check: byte values not compared (range only)", T_CBC, CE, "var invalid = badRange | badBytes;", "var invalid = badRange;")
M("E19", "padding check: only the last byte checked", T_CBC, CE, "diff |= (padded[padded.Length - 1 - i] ^ pad) & -covered;", "diff |= (padded[padded.Length - 1 - i] ^ pad) & -covered & -(i == 0 ? 1 : 0);")
M("E20", "padding check: loop skips the 16th byte from the end", T_CBC, CE, "for (var i = 0; i < BlockSize; i++)\n        {\n            var covered", "for (var i = 0; i < BlockSize - 1; i++)\n        {\n            var covered")
M("E21", "padding check: covers pad-1 bytes (oldest pad byte unchecked)", T_CBC, CE, "var covered = (int)((uint)(i - pad) >> 31);", "var covered = (int)((uint)(i - pad + 1) >> 31);")
M("E22", "padding check: covers pad+1 bytes (reads a data byte)", T_CBC, CE, "var covered = (int)((uint)(i - pad) >> 31);", "var covered = (int)((uint)(i - pad - 1) >> 31);")
M("E23", "padding check: early exit on the first mismatch (data-dependent branch)", T_CBC, CE, "diff |= (padded[padded.Length - 1 - i] ^ pad) & -covered;", "diff |= (padded[padded.Length - 1 - i] ^ pad) & -covered;\n            if (diff != 0) { return -1; }")
M("E24", "padding check: break after the pad region (data-dependent exit)", T_CBC, CE, "var covered = (int)((uint)(i - pad) >> 31); // 1 if i < pad", "var covered = (int)((uint)(i - pad) >> 31); // 1 if i < pad\n            if (covered == 0) { break; }")
M("E25", "padding check: range lower bound pad 1 -> 0 accepted", T_CBC, CE, "var badRange = (int)((uint)((pad - 1) | (BlockSize - pad)) >> 31);", "var badRange = (int)((uint)((pad) | (BlockSize - pad)) >> 31);")
M("E26", "padding check: pad 16 rejected", T_CBC, CE, "var badRange = (int)((uint)((pad - 1) | (BlockSize - pad)) >> 31);", "var badRange = (int)((uint)((pad - 1) | (BlockSize - 1 - pad)) >> 31);")
M("E27", "padding check: pad 17 accepted", T_CBC, CE, "var badRange = (int)((uint)((pad - 1) | (BlockSize - pad)) >> 31);", "var badRange = (int)((uint)((pad - 1) | (BlockSize + 1 - pad)) >> 31);")
M("E28", "padding check: result ignores the invalid flag", T_CBC, CE, "return (length & (invalid - 1)) | -invalid;", "return length;")
M("E29", "padding check: non multiple-of-16 length accepted", T_CBC, CE, "if (padded.Length < BlockSize || padded.Length % BlockSize != 0)\n        {\n            return -1;", "if (padded.Length < BlockSize)\n        {\n            return -1;")
M("E30", "padding check: empty input not rejected", T_CBC, CE, "if (padded.Length < BlockSize || padded.Length % BlockSize != 0)\n        {\n            return -1;", "if (padded.Length < 1 || padded.Length % BlockSize != 0)\n        {\n            return -1;")
M("E31", "cancellation interval 4096 -> 4097", T_CBC, CE, "public const int CancellationInterval = 4096;", "public const int CancellationInterval = 4097;")
M("E32", "cancellation interval 4096 -> 4095", T_CBC, CE, "public const int CancellationInterval = 4096;", "public const int CancellationInterval = 4095;")
M("E33", "encrypt: cancellation check removed", T_CBC, CE, ENC_HEAD, ENC_HEAD.replace("                    cancellationToken.ThrowIfCancellationRequested();\n", ""))
M("E34", "decrypt: cancellation check removed", T_CBC, CE, DEC_HEAD, DEC_HEAD.replace("                    cancellationToken.ThrowIfCancellationRequested();\n", ""))
M("E35", "encrypt: check after the first block instead of before ((i+1) % interval)", T_CBC, CE, ENC_HEAD, ENC_HEAD.replace("if (i % CancellationInterval == 0)", "if ((i + 1) % CancellationInterval == 0)"))
M("E36", "decrypt: check after the first block instead of before ((i+1) % interval)", T_CBC, CE, DEC_HEAD, DEC_HEAD.replace("if (i % CancellationInterval == 0)", "if ((i + 1) % CancellationInterval == 0)"))
M("E37", "encrypt: destination not zeroed on exception", T_CBC, CE, "CryptographicOperations.ZeroMemory(payload);\n            throw;", "throw;")
M("E38", "decrypt: destination not zeroed on exception", T_CBC, CE, "CryptographicOperations.ZeroMemory(destination);\n            throw;", "throw;")
M("E39", "encrypt: chain buffer not zeroed", T_CBC, CE, "CryptographicOperations.ZeroMemory(chain);", "_ = chain;")
M("E40", "encrypt: one block too few (last block dropped)", T_CBC, CE, "var blocks = payload.Length / BlockSize;\n            iv.CopyTo(chain);", "var blocks = payload.Length / BlockSize - 1;\n            iv.CopyTo(chain);")
M("E41", "decrypt: last block dropped", T_CBC, CE, "var blocks = payload.Length / BlockSize;\n            for", "var blocks = payload.Length / BlockSize - 1;\n            for")
M("E42", "encrypt uses the inverse transformation", T_CBC, CE, "pipeline.Forward(block);", "pipeline.Inverse(block);")
M("E43", "decrypt uses the forward transformation", T_CBC, CE, "pipeline.Inverse(block);", "pipeline.Forward(block);")
M("E44", "xor helper skips the last byte", T_CBC, CE, "for (var i = 0; i < BlockSize; i++)\n        {\n            block[i] ^= other[i];", "for (var i = 0; i < BlockSize - 1; i++)\n        {\n            block[i] ^= other[i];")
M("E45", "EQUIV-CHECK: full block copied via the partial branch (remaining >= 16 -> > 16)", T_CBC, CE, "if (remaining >= BlockSize)", "if (remaining > BlockSize)")
M("E46", "IV length check < instead of !=", T_CBC, CE, "if (iv.Length != BlockSize)", "if (iv.Length < BlockSize)")
M("E47", "encrypt payload length check != -> <", T_CBC, CE, "if (payload.Length != PaddedLength(plaintext.Length))", "if (payload.Length < PaddedLength(plaintext.Length))")
M("E48", "decrypt destination length check != removed (only payload shape)", T_CBC, CE, "|| destination.Length != payload.Length)", "|| destination.Length < payload.Length)")
M("E49", "decrypt: empty payload accepted", T_CBC, CE, "if (payload.Length < BlockSize || payload.Length % BlockSize != 0 || destination.Length != payload.Length)", "if (payload.Length < 0 || payload.Length % BlockSize != 0 || destination.Length != payload.Length)")
M("E50", "decrypt: non multiple-of-16 payload accepted", T_CBC, CE, "if (payload.Length < BlockSize || payload.Length % BlockSize != 0 || destination.Length != payload.Length)", "if (payload.Length < BlockSize || destination.Length != payload.Length)")

# ---------------------------------------------------------------- inner layers (L)
M("L01", "mode 2: constant seed instead of a fresh profile", T_ENV, IL, "CipherProfileGeneratorV4.GenerateFresh() : CipherProfileGeneratorV4.Generate(_fixedSeed)", "CipherProfileGeneratorV4.Generate(new byte[32]) : CipherProfileGeneratorV4.Generate(_fixedSeed)")
M("L02", "mode 2: seed not written to the header", T_ENV, IL, "profile.Seed.AsSpan().CopyTo(seed);", "_ = seed;")
M("L03", "round-key count: every transformation counted", T_VEC, IL, "n += descriptor.Type == TransformationType.XorRoundKey ? 1 : 0;", "n += 1;")
M("L04", "round-key count doubled", T_VEC, IL, "n += descriptor.Type == TransformationType.XorRoundKey ? 1 : 0;", "n += descriptor.Type == TransformationType.XorRoundKey ? 2 : 0;")
M("L05", "encrypt: IV buffer not zeroed", T_ZERO, IL, "DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, cancellationToken);\n        }\n        finally\n        {\n            CryptographicOperations.ZeroMemory(iv);", "DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, cancellationToken);\n        }\n        finally\n        {")
M("L06", "decrypt: IV buffer not zeroed", T_ZERO, IL, "return length;\n        }\n        finally\n        {\n            CryptographicOperations.ZeroMemory(iv);", "return length;\n        }\n        finally\n        {")
M("L07", "encrypt: pipeline not disposed", T_ZERO, IL, "CryptographicOperations.ZeroMemory(iv);\n            pipeline?.Dispose();\n        }\n    }\n\n    public int Decrypt", "CryptographicOperations.ZeroMemory(iv);\n        }\n    }\n\n    public int Decrypt")
M("L08", "decrypt: pipeline not disposed", T_ZERO, IL, "CryptographicOperations.ZeroMemory(iv);\n            pipeline?.Dispose();\n        }\n    }\n\n    private ExperimentalTransformationPipeline BuildPipeline", "CryptographicOperations.ZeroMemory(iv);\n        }\n    }\n\n    private ExperimentalTransformationPipeline BuildPipeline")
M("L09", "BuildPipeline: round keys not zeroed", T_ZERO, IL, "            CryptographicOperations.ZeroMemory(roundKeys);\n", "")
M("L10", "BuildPipeline: K_T not zeroed in finally", T_ZERO, IL, "finally\n        {\n            CryptographicOperations.ZeroMemory(transformKey);\n            CryptographicOperations.ZeroMemory(roundKeys);", "finally\n        {\n            CryptographicOperations.ZeroMemory(roundKeys);")
M("L11", "BuildPipeline: early K_T zeroing removed (finally still zeroes)", T_ZERO, IL, "            CryptographicOperations.ZeroMemory(transformKey);\n            return ExperimentalTransformationPipeline.Create", "            return ExperimentalTransformationPipeline.Create")
M("L12", "decrypt: plaintext buffer not zeroed on a padding failure", T_ZERO, IL, "                CryptographicOperations.ZeroMemory(plaintext);\n                _observer?.Invoke(", "                _observer?.Invoke(")
M("L13", "decrypt: padding failure returns -1 instead of throwing", T_ENV, IL, "if (length < 0)\n            {\n                CryptographicOperations.ZeroMemory(plaintext);", "if (length < -1)\n            {\n                CryptographicOperations.ZeroMemory(plaintext);")
M("L14", "decrypt: padding removal skipped (returns the padded length)", T_ENV, IL, "var length = DclCbcEngine.RemovePadding(work);", "var length = work.Length;")
M("L15", "decrypt: profile regenerated from a fresh seed instead of the authenticated seed", T_ENV, IL, "var profile = CipherProfileGeneratorV4.Generate(seed); // validates", "var profile = CipherProfileGeneratorV4.GenerateFresh(); _ = seed; // validates")

# ---------------------------------------------------------------- envelope header (H)
BAD = " && header.Length < 0"
M("H01", "magic check removed", T_ENV, EH, "if (!header.Slice(MagicOffset, 4).SequenceEqual(Magic))", "if (!header.Slice(MagicOffset, 4).SequenceEqual(Magic)" + BAD + ")")
M("H02", "magic: only the first 3 bytes compared", T_ENV, EH, "if (!header.Slice(MagicOffset, 4).SequenceEqual(Magic))", "if (!header.Slice(MagicOffset, 3).SequenceEqual(Magic[..3]))")
M("H03", "version check removed", T_ENV, EH, "if (header[VersionOffset] != 0)", "if (header[VersionOffset] != 0" + BAD + ")")
M("H04", "version check widened (accepts 1)", T_ENV, EH, "if (header[VersionOffset] != 0)", "if (header[VersionOffset] > 1)")
M("H05", "mode check removed", T_ENV, EH, "if (modeByte is < 1 or > 2)", "if (modeByte is < 1 or > 2" + BAD + ")")
M("H06", "mode check widened (accepts 3)", T_ENV, EH, "if (modeByte is < 1 or > 2)", "if (modeByte is < 1 or > 3)")
M("H07", "mode check widened (accepts 0)", T_ENV, EH, "if (modeByte is < 1 or > 2)", "if (modeByte is < 0 or > 2)")
M("H08", "aeadId check removed", T_ENV, EH, "if (aeadByte is < 1 or > 2)", "if (aeadByte is < 1 or > 2" + BAD + ")")
M("H09", "aeadId check widened (accepts 3)", T_ENV, EH, "if (aeadByte is < 1 or > 2)", "if (aeadByte is < 1 or > 3)")
M("H10", "aeadId check widened (accepts 0)", T_ENV, EH, "if (aeadByte is < 1 or > 2)", "if (aeadByte is < 0 or > 2)")
M("H11", "flags check removed", T_ENV, EH, "if (header[FlagsOffset] != 0)", "if (header[FlagsOffset] != 0" + BAD + ")")
M("H12", "flags check widened (accepts 1)", T_ENV, EH, "if (header[FlagsOffset] != 0)", "if (header[FlagsOffset] > 1)")
M("H13", "flags check only the low bit", T_ENV, EH, "if (header[FlagsOffset] != 0)", "if ((header[FlagsOffset] & 1) != 0)")
M("H14", "generatorVersion check removed", T_ENV, EH, "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))", "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0)" + BAD + ")")
M("H15", "generatorVersion expectation inverted between modes", T_ENV, EH, "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))", "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)0 : (ushort)4))")
M("H16", "generatorVersion: 4 required for both modes", T_ENV, EH, "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))", "if (generatorVersion != (ushort)4)")
M("H17", "generatorVersion: 0 or 4 accepted in either mode", T_ENV, EH, "if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))", "if (generatorVersion != 0 && generatorVersion != 4)")
M("H18", "mode 1: seed-must-be-zero check removed", T_ENV, EH, "if (mode == DclMode.AeadOnly && header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0))", "if (mode == DclMode.AeadOnly && header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0)" + BAD + ")")
M("H19", "mode 1: last seed byte not checked", T_ENV, EH, "header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0))", "header.Slice(SeedOffset, SeedLength - 1).ContainsAnyExcept((byte)0))")
M("H20", "mode 1: first seed byte not checked", T_ENV, EH, "header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0))", "header.Slice(SeedOffset + 1, SeedLength - 1).ContainsAnyExcept((byte)0))")
M("H21", "mode 1: seed-must-be-zero applied to mode 2 as well", T_ENV, EH, "if (mode == DclMode.AeadOnly && header.Slice(SeedOffset", "if (header.Slice(SeedOffset")
M("H22", "payload-length check in Parse removed", T_ENV, EH, "if (!IsValidPayloadLength(mode, payload))", "if (!IsValidPayloadLength(mode, payload)" + BAD + ")")
M("H23", "mode 1 payload cap off by one (< instead of <=)", T_ENV, EH, "? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength", "? payloadLength is >= 0 and < EnvelopeLimits.MaxPlaintextLength")
M("H24", "mode 1 payload cap one too large", T_ENV, EH, "? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength", "? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength + 1")
M("H25", "mode 1 accepts negative payload length", T_ENV, EH, "? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength", "? payloadLength is >= -1 and <= EnvelopeLimits.MaxPlaintextLength")
M("H26", "mode 1 rejects payload length 0", T_ENV, EH, "? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength", "? payloadLength is >= 1 and <= EnvelopeLimits.MaxPlaintextLength")
M("H27", "mode 2 accepts payload length 0", T_ENV, EH, ": payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;", ": payloadLength is >= 0 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;")
M("H28", "mode 2 minimum payload 16 -> 32", T_ENV, EH, ": payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;", ": payloadLength is >= 32 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;")
M("H29", "mode 2 cap off by one (< instead of <=)", T_ENV, EH, ": payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;", ": payloadLength is >= 16 and < EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;")
M("H30", "mode 2 cap one too large", T_ENV, EH, ": payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;", ": payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength + 1 && payloadLength % 16 == 0;")
M("H31", "mode 2 multiple-of-16 check removed", T_ENV, EH, " && payloadLength % 16 == 0;", ";")
M("H32", "mode 2 multiple-of-8 instead of 16", T_ENV, EH, " && payloadLength % 16 == 0;", " && payloadLength % 8 == 0;")
M("H33", "total length: != -> < (trailing bytes accepted)", T_ENV, EH, "if (totalLength != EnvelopeLimits.Overhead + (long)payload)", "if (totalLength < EnvelopeLimits.Overhead + (long)payload)")
M("H34", "total length: != -> > (truncated envelopes accepted)", T_ENV, EH, "if (totalLength != EnvelopeLimits.Overhead + (long)payload)", "if (totalLength > EnvelopeLimits.Overhead + (long)payload)")
M("H35", "total length: check removed", T_ENV, EH, "if (totalLength != EnvelopeLimits.Overhead + (long)payload)", "if (totalLength != EnvelopeLimits.Overhead + (long)payload" + BAD + ")")
M("H36", "total length: tag omitted from the expectation (90 + P)", T_ENV, EH, "if (totalLength != EnvelopeLimits.Overhead + (long)payload)", "if (totalLength != EnvelopeLimits.HeaderLength + (long)payload)")
M("H37", "too-short check on the claimed total length removed", T_ENV, EH, "if (header.Length < EnvelopeLimits.HeaderLength || totalLength < EnvelopeLimits.HeaderLength)", "if (header.Length < EnvelopeLimits.HeaderLength)")
M("H38", "too-short check: header 89 bytes accepted", T_ENV, EH, "if (header.Length < EnvelopeLimits.HeaderLength || totalLength < EnvelopeLimits.HeaderLength)", "if (header.Length < EnvelopeLimits.HeaderLength - 1 || totalLength < EnvelopeLimits.HeaderLength)")
M("H39", "generator version read little-endian", T_ENV, EH, "BinaryPrimitives.ReadUInt16BigEndian(header[GeneratorVersionOffset..])", "BinaryPrimitives.ReadUInt16LittleEndian(header[GeneratorVersionOffset..])")
M("H40", "payload length read little-endian", T_ENV, EH, "BinaryPrimitives.ReadUInt32BigEndian(header[PayloadLengthOffset..])", "BinaryPrimitives.ReadUInt32LittleEndian(header[PayloadLengthOffset..])")
M("H41", "parsed mode and algorithm swapped", T_ENV, EH, "return new EnvelopeHeader(mode, (AeadAlgorithm)aeadByte, generatorVersion, (int)payload);", "return new EnvelopeHeader((DclMode)aeadByte, (AeadAlgorithm)modeByte, generatorVersion, (int)payload);")
M("H42", "policy: mode check removed", T_ENV, EH, "if (!policy.AllowsMode(Mode))", "if (!policy.AllowsMode(Mode)" + BAD.replace("header.Length", "PayloadLength") + ")")
M("H43", "policy: AEAD check removed", T_ENV, EH, "if (!policy.AllowsAlgorithm(Algorithm))", "if (!policy.AllowsAlgorithm(Algorithm)" + BAD.replace("header.Length", "PayloadLength") + ")")
M("H44", "policy: generator-version check removed", T_ENV, EH, "if (Mode == DclMode.DclInsideAead && !policy.AllowsGeneratorVersion(GeneratorVersion))", "if (Mode == DclMode.DclInsideAead && !policy.AllowsGeneratorVersion(GeneratorVersion)" + BAD.replace("header.Length", "PayloadLength") + ")")
M("H45", "policy: generator-version check applied to mode 1 too", T_ENV, EH, "if (Mode == DclMode.DclInsideAead && !policy.AllowsGeneratorVersion(GeneratorVersion))", "if (!policy.AllowsGeneratorVersion(GeneratorVersion))")
M("H46", "policy: payload cap check removed", T_ENV, EH, "if (PayloadLength > policy.MaxPayloadLength)", "if (PayloadLength > policy.MaxPayloadLength" + BAD.replace("header.Length", "PayloadLength") + ")")
M("H47", "policy: payload cap >= instead of >", T_ENV, EH, "if (PayloadLength > policy.MaxPayloadLength)", "if (PayloadLength >= policy.MaxPayloadLength)")
M("H48", "policy: payload cap + 1", T_ENV, EH, "if (PayloadLength > policy.MaxPayloadLength)", "if (PayloadLength > policy.MaxPayloadLength + 1)")

# ---------------------------------------------------------------- policy (P)
M("P01", "AllowsMode: first allowed mode never matches (> 0)", T_ENV, PO, "Array.IndexOf(_modes, mode) >= 0", "Array.IndexOf(_modes, mode) > 0")
M("P02", "AllowsAlgorithm: first allowed algorithm never matches (> 0)", T_ENV, PO, "Array.IndexOf(_algorithms, algorithm) >= 0", "Array.IndexOf(_algorithms, algorithm) > 0")
M("P03", "AllowsGeneratorVersion: first allowed version never matches (> 0)", T_ENV, PO, "Array.IndexOf(_generatorVersions, version) >= 0", "Array.IndexOf(_generatorVersions, version) > 0")
M("P04", "default policy allows only mode 2", T_ENV, PO, "allowedModes is null ? [DclMode.AeadOnly, DclMode.DclInsideAead]", "allowedModes is null ? [DclMode.DclInsideAead]")
M("P05", "default policy allows only AES-GCM", T_ENV, PO, "[AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] :", "[AeadAlgorithm.Aes256Gcm] :")
M("P06", "default policy allows generator versions 3 and 4", T_ENV, PO, "allowedGeneratorVersions is null ? [4]", "allowedGeneratorVersions is null ? [4, 3]")
M("P07", "default policy allows generator version 3 instead of 4", T_ENV, PO, "allowedGeneratorVersions is null ? [4]", "allowedGeneratorVersions is null ? [3]")
M("P08", "default maximum payload = plaintext cap (no padding block)", T_ENV, PO, "int maxPayloadLength = EnvelopeLimits.MaxPayloadLength)", "int maxPayloadLength = EnvelopeLimits.MaxPlaintextLength)")
M("P09", "maxPayloadLength cap one too large", T_ENV, PO, "maxPayloadLength is < 0 or > EnvelopeLimits.MaxPayloadLength", "maxPayloadLength is < 0 or > EnvelopeLimits.MaxPayloadLength + 1")
M("P10", "maxPayloadLength 0 rejected", T_ENV, PO, "maxPayloadLength is < 0 or > EnvelopeLimits.MaxPayloadLength", "maxPayloadLength is < 1 or > EnvelopeLimits.MaxPayloadLength")
M("P11", "maxPayloadLength cap off by one (>=)", T_ENV, PO, "maxPayloadLength is < 0 or > EnvelopeLimits.MaxPayloadLength", "maxPayloadLength is < 0 or >= EnvelopeLimits.MaxPayloadLength")
M("P12", "empty mode set accepted", T_ENV, PO, "if (_modes.Length == 0 || _algorithms.Length == 0", "if (_algorithms.Length == 0")
M("P13", "undefined mode value accepted", T_ENV, PO, "_modes.Any(m => !Enum.IsDefined(m))", "false")
M("P14", "undefined algorithm value accepted", T_ENV, PO, "_algorithms.Any(a => !Enum.IsDefined(a))", "false")
M("P15", "empty generator-version set accepted", T_ENV, PO, "|| _generatorVersions.Length == 0", "")

# ---------------------------------------------------------------- AEAD wrappers (A)
M("A01", "IsSupported(undefined id) -> true", T_AEAD, AC, "AeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305.IsSupported,\n        _ => false,", "AeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305.IsSupported,\n        _ => true,")
M("A02", "IsSupported(ChaCha) hard-wired true (platform has ChaCha)", T_AEAD, AC, "AeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305.IsSupported,", "AeadAlgorithm.ChaCha20Poly1305 => true,")
M("A03", "IsSupported(AES) hard-wired true (platform has AES-GCM)", T_AEAD, AC, "AeadAlgorithm.Aes256Gcm => AesGcm.IsSupported,", "AeadAlgorithm.Aes256Gcm => true,")
M("A04", "Seal: ChaCha IsSupported guard removed", T_AEAD, AC, "case AeadAlgorithm.ChaCha20Poly1305 when ChaCha20Poly1305.IsSupported:\n                using (var chacha = new ChaCha20Poly1305(key))\n                {\n                    chacha.Encrypt", "case AeadAlgorithm.ChaCha20Poly1305:\n                using (var chacha = new ChaCha20Poly1305(key))\n                {\n                    chacha.Encrypt")
M("A05", "Open: ChaCha IsSupported guard removed", T_AEAD, AC, "case AeadAlgorithm.ChaCha20Poly1305 when ChaCha20Poly1305.IsSupported:\n                    using (var chacha = new ChaCha20Poly1305(key))\n                    {\n                        chacha.Decrypt", "case AeadAlgorithm.ChaCha20Poly1305:\n                    using (var chacha = new ChaCha20Poly1305(key))\n                    {\n                        chacha.Decrypt")
M("A06", "Seal: undefined algorithm silently does nothing", T_AEAD, AC, "            default:\n                throw new PlatformNotSupportedException(\"The requested AEAD algorithm is not supported on this platform.\");\n        }\n    }\n\n    /// <summary>Verifies", "            default:\n                break;\n        }\n    }\n\n    /// <summary>Verifies")
M("A07", "Open: undefined algorithm returns false instead of throwing", T_AEAD, AC, "                default:\n                    throw new PlatformNotSupportedException(\"The requested AEAD algorithm is not supported on this platform.\");", "                default:\n                    return false;")
M("A08", "Seal: undefined algorithm falls back to AES-GCM", T_AEAD, AC, "            default:\n                throw new PlatformNotSupportedException(\"The requested AEAD algorithm is not supported on this platform.\");\n        }\n    }\n\n    /// <summary>Verifies", "            default:\n                using (var fb = new AesGcm(key, TagLength)) { fb.Encrypt(nonce, plaintext, ciphertext, tag, aad); }\n                break;\n        }\n    }\n\n    /// <summary>Verifies")
M("A09", "Open: plaintext not zeroed on authentication failure (AEAD wrapper)", T_AEAD, AC, "            CryptographicOperations.ZeroMemory(plaintext);\n            return false;", "            return false;")
M("A10", "Open: every exception becomes 'false' (catch (Exception) instead of the tag-mismatch type)", T_AEAD, AC, "catch (AuthenticationTagMismatchException)", "catch (Exception ex) when (ex is not null)")  # filtered: an unfiltered catch (Exception) before the general catch does not compile (CS1058)
M("A11", "RequireShapes: key length != -> <", T_AEAD, AC, "if (key.Length != KeyLength)", "if (key.Length < KeyLength)")
M("A12", "RequireShapes: nonce length != -> <", T_AEAD, AC, "if (nonce.Length != NonceLength)", "if (nonce.Length < NonceLength)")
M("A13", "RequireShapes: tag length != -> <", T_AEAD, AC, "if (tagLength != TagLength)", "if (tagLength < TagLength)")
M("A14", "RequireShapes: nonce check removed", T_AEAD, AC, "if (nonce.Length != NonceLength)", "if (nonce.Length != NonceLength" + BAD.replace("header.Length", "key.Length") + ")")
M("A15", "EnvelopeLimits.TagLength 16 -> 15", T_ENV, EL, "public const int TagLength = 16;", "public const int TagLength = 15;")

# ---------------------------------------------------------------- envelope core (C)
M("C01", "encrypt: master key length check removed", T_ENV, EC, "        RequireMasterKey(masterKey);\n        RequirePlaintextLength(plaintext.Length);", "        RequirePlaintextLength(plaintext.Length);")
M("C02", "decrypt: master key length check removed", T_ENV, EC, "        RequireMasterKey(masterKey);\n        ArgumentNullException.ThrowIfNull(policy);\n        cancellationToken.ThrowIfCancellationRequested();", "        ArgumentNullException.ThrowIfNull(policy);\n        cancellationToken.ThrowIfCancellationRequested();")
M("C03", "verify: master key length check removed", T_ENV, EC, "        RequireMasterKey(masterKey);\n        ArgumentNullException.ThrowIfNull(policy);\n        Span<byte> headerBytes", "        ArgumentNullException.ThrowIfNull(policy);\n        Span<byte> headerBytes")
M("C04", "master key length: != -> < (long keys accepted)", T_ENV, EC, "if (masterKey.Length != EnvelopeLimits.MasterKeyLength)", "if (masterKey.Length < EnvelopeLimits.MasterKeyLength)")
M("C05", "master key length: != -> > (short keys accepted)", T_ENV, EC, "if (masterKey.Length != EnvelopeLimits.MasterKeyLength)", "if (masterKey.Length > EnvelopeLimits.MasterKeyLength)")
M("C06", "plaintext cap check removed (encrypt)", T_ENV, EC, "        RequirePlaintextLength(plaintext.Length);\n", "")
M("C07", "plaintext cap off by one (>=)", T_ENV, EC, "if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength)", "if (length is < 0 or >= EnvelopeLimits.MaxPlaintextLength)")
M("C08", "plaintext cap one too large", T_ENV, EC, "if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength)", "if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength + 1)")
M("C09", "plaintext cap: 0 rejected", T_ENV, EC, "if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength)", "if (length is < 1 or > EnvelopeLimits.MaxPlaintextLength)")
M("C10", "plaintext cap: -1 accepted", T_ENV, EC, "if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength)", "if (length is < -1 or > EnvelopeLimits.MaxPlaintextLength)")
M("C11", "encrypt: options null check removed", T_ENV, EC, "        ArgumentNullException.ThrowIfNull(options);\n", "")
M("C12", "decrypt: policy null check removed", T_ENV, EC, "        ArgumentNullException.ThrowIfNull(policy);\n        cancellationToken.ThrowIfCancellationRequested();", "        cancellationToken.ThrowIfCancellationRequested();")
M("C13", "verify: policy null check removed", T_ENV, EC, "        ArgumentNullException.ThrowIfNull(policy);\n        Span<byte> headerBytes", "        Span<byte> headerBytes")
M("C14", "encrypt: early cancellation check removed", T_ENV, EC, "ArgumentNullException.ThrowIfNull(options);\n        cancellationToken.ThrowIfCancellationRequested();\n        RequireSupported", "ArgumentNullException.ThrowIfNull(options);\n        RequireSupported")
M("C15", "decrypt: early cancellation check removed", T_ENV, EC, "        cancellationToken.ThrowIfCancellationRequested();\n        Span<byte> headerBytes = stackalloc", "        Span<byte> headerBytes = stackalloc")
M("C16", "encrypt: IsSupported check removed", T_ENV, EC, "        RequireSupported(context, options.Algorithm);\n", "")
M("C17", "decrypt: IsSupported check removed", T_ENV, EC, "        RequireSupported(context, header.Algorithm);\n\n        var length = header.PayloadLength;\n        byte[]? payload", "        var length = header.PayloadLength;\n        byte[]? payload")
M("C18", "verify: IsSupported check removed", T_ENV, EC, "        RequireSupported(context, header.Algorithm);\n\n        var length = header.PayloadLength;\n        var scratch", "        var length = header.PayloadLength;\n        var scratch")
M("C19", "encrypt: fixed seed ignored", T_VEC, EC, "var layer = context.LayerFor(options.Mode, fixedSeed);", "var layer = context.LayerFor(options.Mode, null);")
M("C20", "encrypt: inner GetPayloadLength: every exception incl. cancellation wrapped as 'inner layer failed'", T_ENV, EC, "payloadLength = layer.GetPayloadLength(plaintext.Length);\n        }\n        catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))", "payloadLength = layer.GetPayloadLength(plaintext.Length);\n        }\n        catch (Exception)")
M("C21", "encrypt: cancellation inside the layer wrapped as 'inner layer failed'", T_ENV, EC, "cancellationToken);\n            }\n            catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))", "cancellationToken);\n            }\n            catch (Exception)")
M("C22", "encrypt: payload-length validation of the layer removed", T_ENV, EC, "if (!EnvelopeHeader.IsValidPayloadLength(options.Mode, payloadLength))", "if (payloadLength == -12345 && !EnvelopeHeader.IsValidPayloadLength(options.Mode, payloadLength))")
M("C23", "encrypt: magic written as DCLY", T_ENV, EC, '"DCLX"u8.CopyTo(header);', '"DCLY"u8.CopyTo(header);')
M("C24", "encrypt: mode and aeadId header bytes swapped", T_ENV, EC, "header[EnvelopeHeader.ModeOffset] = (byte)options.Mode;\n            header[EnvelopeHeader.AeadIdOffset] = (byte)options.Algorithm;", "header[EnvelopeHeader.ModeOffset] = (byte)options.Algorithm;\n            header[EnvelopeHeader.AeadIdOffset] = (byte)options.Mode;")
M("C25", "encrypt: generator version 3 for mode 2", T_ENV, EC, "options.Mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0", "options.Mode == DclMode.DclInsideAead ? (ushort)3 : (ushort)0")
M("C26", "encrypt: payload length written little-endian", T_ENV, EC, "BinaryPrimitives.WriteUInt32BigEndian(header[EnvelopeHeader.PayloadLengthOffset..], (uint)payloadLength);", "BinaryPrimitives.WriteUInt32LittleEndian(header[EnvelopeHeader.PayloadLengthOffset..], (uint)payloadLength);")
M("C27", "encrypt: header seed region left in place for mode 1 (not zero check): seed written 0xFF in mode 1", T_ENV, EC, "BinaryPrimitives.WriteUInt32BigEndian(header[EnvelopeHeader.PayloadLengthOffset..], (uint)payloadLength);", "BinaryPrimitives.WriteUInt32BigEndian(header[EnvelopeHeader.PayloadLengthOffset..], (uint)payloadLength); if (options.Mode == DclMode.AeadOnly) { header.Slice(EnvelopeHeader.SeedOffset, 1)[0] = 1; }")


def aad_helper(off, ln):
    return ("    private static byte[] AadMut(ReadOnlySpan<byte> h)\n    {\n        var c = h.ToArray();\n        c.AsSpan(" + str(off) + ", " + str(ln) + ").Clear();\n        return c;\n    }\n\n    private static void RequireMasterKey(ReadOnlySpan<byte> masterKey)")


SEAL_AAD = "output.AsSpan(EnvelopeLimits.HeaderLength + payloadLength, EnvelopeLimits.TagLength),\n                header);"
OPEN_AAD = "var aad = headerBytes; // the bytes exactly as read (one snapshot), never a re-serialization"
REQ = "    private static void RequireMasterKey(ReadOnlySpan<byte> masterKey)"
for mid, name, off, ln in [("C28", "magic+version", 0, 5), ("C29", "mode", 5, 1), ("C30", "aeadId", 6, 1), ("C31", "flags", 7, 1), ("C32", "generator version", 8, 2), ("C33", "salt", 10, 32),
                           ("C34", "nonce", 42, 12), ("C35", "seed", 54, 32), ("C36", "payload length", 86, 4)]:
    MM(mid, f"AAD (both sides) excludes the {name} field", T_VEC, [
        (EC, SEAL_AAD, "output.AsSpan(EnvelopeLimits.HeaderLength + payloadLength, EnvelopeLimits.TagLength),\n                AadMut(header));"),
        (EC, OPEN_AAD, "var aad = AadMut(envelope[..EnvelopeLimits.HeaderLength]);"),
        (EC, REQ, aad_helper(off, ln))])
MM("C37", "AAD (both sides) empty", T_VEC, [
    (EC, SEAL_AAD, "output.AsSpan(EnvelopeLimits.HeaderLength + payloadLength, EnvelopeLimits.TagLength),\n                ReadOnlySpan<byte>.Empty);"),
    (EC, OPEN_AAD, "var aad = ReadOnlySpan<byte>.Empty;")])
M("C38", "AAD on open only: header re-serialized from the parsed fields", T_ENV, EC, OPEN_AAD,
  "var rs = new byte[EnvelopeLimits.HeaderLength]; \"DCLX\"u8.CopyTo(rs); rs[EnvelopeHeader.ModeOffset] = (byte)header.Mode; rs[EnvelopeHeader.AeadIdOffset] = (byte)header.Algorithm; BinaryPrimitives.WriteUInt16BigEndian(rs.AsSpan(EnvelopeHeader.GeneratorVersionOffset), header.GeneratorVersion); headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength + EnvelopeHeader.NonceLength + EnvelopeHeader.SeedLength).CopyTo(rs.AsSpan(EnvelopeHeader.SaltOffset)); BinaryPrimitives.WriteUInt32BigEndian(rs.AsSpan(EnvelopeHeader.PayloadLengthOffset), (uint)header.PayloadLength); ReadOnlySpan<byte> aad = rs;")
M("C39", "AAD on seal only excludes nothing but open uses first 86 bytes (payload length excluded on open only)", T_ENV, EC, OPEN_AAD, "var aad = headerBytes[..EnvelopeHeader.PayloadLengthOffset];")
M("C40", "K_A: mode byte constant 1 (both sides)", T_VEC, EC, "(byte)options.Mode, (byte)options.Algorithm, keyA);", "(byte)1, (byte)options.Algorithm, keyA);")
M("C41", "K_A: mode byte constant 2 on the decrypt side", T_ENV, EC, "(byte)header.Mode, (byte)header.Algorithm, keyA);", "(byte)2, (byte)header.Algorithm, keyA);")
M("C42", "K_A: aeadId constant 1 on the encrypt side", T_ENV, EC, "(byte)options.Mode, (byte)options.Algorithm, keyA);", "(byte)options.Mode, (byte)1, keyA);")
M("C43", "K_A: aeadId constant 1 on the decrypt side", T_ENV, EC, "(byte)header.Mode, (byte)header.Algorithm, keyA);", "(byte)header.Mode, (byte)1, keyA);")
M("C44", "K_A: mode and aeadId swapped on the encrypt side", T_ENV, EC, "(byte)options.Mode, (byte)options.Algorithm, keyA);", "(byte)options.Algorithm, (byte)options.Mode, keyA);")
M("C45", "K_A: mode and aeadId swapped on the decrypt side", T_ENV, EC, "(byte)header.Mode, (byte)header.Algorithm, keyA);", "(byte)header.Algorithm, (byte)header.Mode, keyA);")
M("C46", "K_A salt taken from the nonce region (encrypt)", T_ENV, EC, "DclKeySchedule.DeriveAeadKey(masterKey, header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength),", "DclKeySchedule.DeriveAeadKey(masterKey, header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.SaltLength),")
M("C47", "AEAD seal/open ciphertext offsets: tag taken from the wrong place on open", T_ENV, EC, "envelope.Slice(EnvelopeLimits.HeaderLength + header.PayloadLength, EnvelopeLimits.TagLength),", "envelope.Slice(EnvelopeLimits.HeaderLength + header.PayloadLength - 1, EnvelopeLimits.TagLength),")
# order mutations
INJ = "            Authenticate(context, masterKey, headerBytes, envelope, header, payload.AsSpan(0, length));"
M("C48", "ORDER: inner inverse (layer.Decrypt) runs BEFORE the AEAD open", T_SPY, EC, INJ,
  "            try { context.LayerFor(header.Mode, null).Decrypt(masterKey, headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), headerBytes.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength), envelope.Slice(EnvelopeLimits.HeaderLength, length), new byte[length], cancellationToken); } catch (Exception) { }\n" + INJ)  # own buffer: the first version used work (still null here), threw before the call and was a no-op
M("C49", "ORDER: profile generation from the unauthenticated seed BEFORE the AEAD open", T_SPY, EC, INJ,
  "            context.Trace?.Invoke(\"GenerateProfile\"); if (header.Mode == DclMode.DclInsideAead) { try { _ = DCL.Cryptography.Generation.CipherProfileGeneratorV4.Generate(headerBytes.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength)); } catch (Exception) { } }\n" + INJ)
M("C50", "ORDER: K_T derivation BEFORE the AEAD open", T_SPY, EC, INJ,
  "            { context.Trace?.Invoke(\"DeriveTransformKey\"); Span<byte> ktEarly = stackalloc byte[32]; DclKeySchedule.DeriveTransformKey(masterKey, headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), ktEarly); CryptographicOperations.ZeroMemory(ktEarly); }\n" + INJ)
M("C51", "ORDER: processing continues after a tag failure", T_SPY, EC, "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))", "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload) && payload.Length < 0)")
M("C52", "tag failure falls back to the other AEAD algorithm", T_ENV, EC, "            if (!ok)\n            {\n                CryptographicOperations.ZeroMemory(payload);\n                context.BufferObserver", "            if (!ok)\n            {\n                ok = AeadCipher.Open(header.Algorithm == AeadAlgorithm.Aes256Gcm ? AeadAlgorithm.ChaCha20Poly1305 : AeadAlgorithm.Aes256Gcm, keyA, headerBytes.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), envelope.Slice(EnvelopeLimits.HeaderLength, header.PayloadLength), envelope.Slice(EnvelopeLimits.HeaderLength + header.PayloadLength, EnvelopeLimits.TagLength), payload, aad);\n            }\n\n            if (!ok)\n            {\n                CryptographicOperations.ZeroMemory(payload);\n                context.BufferObserver")
M("C53", "tag failure: authentication result always true", T_ENV, EC, "            return ok;\n        }\n        finally", "            return true;\n        }\n        finally")
M("C54", "verify: always returns true after authentication runs", T_ENV, EC, "            return TryAuthenticate(context, masterKey, headerBytes, envelope, header, scratch.AsSpan(0, length));", "            _ = TryAuthenticate(context, masterKey, headerBytes, envelope, header, scratch.AsSpan(0, length)); return true;")
M("C55", "padding failure returns the work buffer instead of failing", T_ENV, EC, "                throw new DecryptionFailedException();\n            }\n        }\n        finally", "                return work.AsSpan(0, length).ToArray();\n            }\n        }\n        finally")
M("C56", "authentication failure: payload not zeroed in TryAuthenticate (observer sees the live buffer)", T_ZERO, EC, "                CryptographicOperations.ZeroMemory(payload);\n                context.BufferObserver?.Invoke(\"Auth.Failure\", payload);", "                context.BufferObserver?.Invoke(\"Auth.Failure\", payload);")
M("C57", "result array not zeroed in the catch (result is always null there)", T_ZERO, EC, "                if (result is not null)\n                {\n                    CryptographicOperations.ZeroMemory(result);\n                }\n\n", "")
M("C58", "decrypt: cancellation not rethrown (wrapped as DecryptionFailed)", T_ENV, EC, "                if (IsCallerCancellation(ex, cancellationToken))\n                {\n                    throw;\n                }\n", "")
M("C59", "plaintext length check: negative accepted (OverflowException path)", T_ENV, EC, "if (plaintextLength < 0 || plaintextLength > length)", "if (plaintextLength > length)")
M("C60", "plaintext length check: > length removed", T_ENV, EC, "if (plaintextLength < 0 || plaintextLength > length)", "if (plaintextLength < 0)")
M("C61", "plaintext length check: >= length", T_ENV, EC, "if (plaintextLength < 0 || plaintextLength > length)", "if (plaintextLength < 0 || plaintextLength >= length)")
M("C62", "plaintext length check: > length + 16", T_ENV, EC, "if (plaintextLength < 0 || plaintextLength > length)", "if (plaintextLength < 0 || plaintextLength > length + 16)")
MM("C63", "uniform failure: tag failure carries a different message", T_ENV, [
    (EX, "    internal DecryptionFailedException()\n        : base(ConstantMessage)\n    {\n    }", "    internal DecryptionFailedException()\n        : base(ConstantMessage)\n    {\n    }\n\n    internal DecryptionFailedException(string detail)\n        : base(ConstantMessage + \" \" + detail)\n    {\n    }"),
    (EC, "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))\n        {\n            throw new DecryptionFailedException();", "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))\n        {\n            throw new DecryptionFailedException(\"tag\");")])
MM("C64", "uniform failure: padding failure carries a different message", T_ENV, [
    (EX, "    internal DecryptionFailedException()\n        : base(ConstantMessage)\n    {\n    }", "    internal DecryptionFailedException()\n        : base(ConstantMessage)\n    {\n    }\n\n    internal DecryptionFailedException(string detail)\n        : base(ConstantMessage + \" \" + detail)\n    {\n    }"),
    (EC, "                // Includes an OperationCanceledException that did not come from the caller's token: it is a failure of the inner layer.\n                throw new DecryptionFailedException();", "                throw new DecryptionFailedException(\"padding\");")])
M("C65", "uniform failure: tag failure raises EnvelopeFormatException instead", T_ENV, EC, "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))\n        {\n            throw new DecryptionFailedException();", "if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))\n        {\n            throw new EnvelopeFormatException(EnvelopeFormatReason.TooShort);")
M("C66", "constant message text changed", T_ENV, EX, 'public const string ConstantMessage = "Decryption failed.";', 'public const string ConstantMessage = "Decryption failed!";')
# randomness
M("C67", "salt constant (all zero)", T_ENV, EC, "Fill(header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), context.FixedSalt);", "Fill(header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), context.FixedSalt ?? new byte[32]);")
M("C68", "nonce constant (all zero)", T_ENV, EC, "Fill(header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), context.FixedNonce);", "Fill(header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), context.FixedNonce ?? new byte[12]);")
MM("C69", "same salt reused for every encryption in the process", T_ENV, [
    (EC, "Fill(header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), context.FixedSalt);", "Fill(header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), context.FixedSalt ?? ReusedSalt);"),
    (EC, REQ, "    private static readonly byte[] ReusedSalt = RandomNumberGenerator.GetBytes(32);\n\n" + REQ)])
MM("C70", "same nonce reused for every encryption in the process", T_ENV, [
    (EC, "Fill(header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), context.FixedNonce);", "Fill(header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), context.FixedNonce ?? ReusedNonce);"),
    (EC, REQ, "    private static readonly byte[] ReusedNonce = RandomNumberGenerator.GetBytes(12);\n\n" + REQ)])
M("C71", "Fill: random source replaced by a counter pattern (predictable nonce and salt)", T_ENV, EC, "RandomNumberGenerator.Fill(destination);", "{ for (var q = 0; q < destination.Length; q++) { destination[q] = (byte)q; } }")
M("C72", "Fill: fixed value length check removed", T_ENV, EC, "if (fixedValue.Length != destination.Length)", "if (fixedValue.Length < 0)")
# zeroization / pooling
M("C73", "encrypt: K_A not zeroed", T_ZERO, EC, "            CryptographicOperations.ZeroMemory(keyA);\n            Release(context, \"Encrypt.Release.payload\"", "            Release(context, \"Encrypt.Release.payload\"")
M("C74", "authenticate: K_A not zeroed", T_ZERO, EC, "        finally\n        {\n            CryptographicOperations.ZeroMemory(keyA);\n        }", "        finally\n        {\n        }")
M("C75", "encrypt: payload buffer release does not zero (Release zeroing removed)", T_ZERO, EC, "        CryptographicOperations.ZeroMemory(buffer);\n        context.BufferObserver?.Invoke(point, buffer);", "        context.BufferObserver?.Invoke(point, buffer);")
M("C76", "Release: observer called before the buffer is zeroed", T_ZERO, EC, "        CryptographicOperations.ZeroMemory(buffer);\n        context.BufferObserver?.Invoke(point, buffer);", "        context.BufferObserver?.Invoke(point, buffer);\n        CryptographicOperations.ZeroMemory(buffer);")
M("C77", "Release: only the first half of the buffer is zeroed", T_ZERO, EC, "        CryptographicOperations.ZeroMemory(buffer);\n        context.BufferObserver?.Invoke(point, buffer);", "        CryptographicOperations.ZeroMemory(buffer.AsSpan(0, buffer.Length / 2));\n        context.BufferObserver?.Invoke(point, buffer);")
M("C78", "Release: buffer returned to the pool uncleared AND not zeroed when pooled", T_ZERO, EC, "        CryptographicOperations.ZeroMemory(buffer);\n        context.BufferObserver?.Invoke(point, buffer);\n        if (pooled)", "        context.BufferObserver?.Invoke(point, buffer);\n        if (!pooled)\n        {\n            CryptographicOperations.ZeroMemory(buffer);\n        }\n\n        if (pooled)")
M("C79", "encrypt: output not zeroed when the AEAD seal throws (unreachable array)", T_ZERO, EC, "CryptographicOperations.ZeroMemory(output);\n            throw;", "throw;")

# ---------------------------------------------------------------- additions for the reviewed code (buffer release, caller cancellation, generator-version restriction, tag-mismatch handling)
M("N01", "IsCallerCancellation: any OperationCanceledException counts (token state ignored)", T_ENV, EC, "ex is OperationCanceledException && token.IsCancellationRequested;", "ex is OperationCanceledException;")
M("N02", "IsCallerCancellation: never (cancellation always wrapped)", T_ENV, EC, "ex is OperationCanceledException && token.IsCancellationRequested;", "false && token.IsCancellationRequested;")
M("N03", "IsCallerCancellation: every exception counts once the token is cancelled", T_ENV, EC, "ex is OperationCanceledException && token.IsCancellationRequested;", "token.IsCancellationRequested;")
M("N04", "Acquire: pooling threshold 16 MiB -> 1 (nothing pooled)", T_ENV, EC, "internal const int PooledLimit = 16 * 1024 * 1024;", "internal const int PooledLimit = 1;")
M("N05", "Acquire: pooling threshold -> int.MaxValue (everything pooled)", T_ENV, EC, "internal const int PooledLimit = 16 * 1024 * 1024;", "internal const int PooledLimit = 1 << 30;")  # int.MaxValue overflowed PooledLimit + 16 in the tests (CS0220)
M("N06", "Acquire: boundary <= -> <", T_ENV, EC, "pooled = length <= PooledLimit;", "pooled = length < PooledLimit;")
M("N07", "Acquire: non-pooled buffers returned to the pool anyway", T_ENV, EC, "        if (pooled)\n        {\n            ArrayPool<byte>.Shared.Return(buffer, clearArray: false);", "        if (true)\n        {\n            ArrayPool<byte>.Shared.Return(buffer, clearArray: false);")
MM("N08", "decrypt: work buffer acquired BEFORE authentication", T_ZERO, [
    (EC, "            Authenticate(context, masterKey, headerBytes, envelope, header, payload.AsSpan(0, length));\n\n            // Only now", "            work = Acquire(length, out workPooled);\n            context.ScratchObserver?.Invoke(work);\n            Authenticate(context, masterKey, headerBytes, envelope, header, payload.AsSpan(0, length));\n\n            // Only now"),
    (EC, "            work = Acquire(length, out workPooled);\n            context.ScratchObserver?.Invoke(work);\n            // Salt and seed", "            // Salt and seed")])
M("N09", "decrypt: the authenticated payload is not released early (still released in finally)", T_ZERO, EC, "                Release(context, \"Decrypt.Release.payload\", payload, payloadPooled);\n                payload = null;\n                result", "                result")
M("N10", "decrypt: payload released early but not nulled (released twice)", T_ZERO, EC, "                payload = null;\n                result", "                result")
M("N11", "decrypt: work buffer never released", T_ZERO, EC, "            if (work is not null)\n            {\n                Release(context, \"Decrypt.Release.work\", work, workPooled);\n            }", "")
M("N12", "decrypt: payload never released in finally", T_ZERO, EC, "            if (payload is not null)\n            {\n                Release(context, \"Decrypt.Release.payload\", payload, payloadPooled);\n            }\n", "")
M("N13", "verify: scratch buffer never released", T_ZERO, EC, "            Release(context, \"Verify.Release.scratch\", scratch, scratchPooled);", "")
M("N14", "encrypt: payload buffer never released", T_ZERO, EC, "            Release(context, \"Encrypt.Release.payload\", payload, payloadPooled);", "")
M("N15", "failure observer for the work buffer reports before zeroing is skipped (Decrypt.Failure.work event removed)", T_ZERO, EC, "                context.BufferObserver?.Invoke(\"Decrypt.Failure.work\", work.AsSpan(0, length));\n", "")
M("N16", "policy: generator versions other than 4 accepted", T_ENV, PO, "if (_generatorVersions.Any(v => v != 4))", "if (_generatorVersions.Any(v => v != 4 && v > 5))")
M("N17", "policy: generator version 4 itself rejected", T_ENV, PO, "if (_generatorVersions.Any(v => v != 4))", "if (_generatorVersions.Any(v => v == 4))")
M("N18", "policy: AllowedModes exposes the writable array", T_ENV, PO, "AllowedModes = Array.AsReadOnly(_modes);", "AllowedModes = _modes;")
M("N19", "policy: AllowedAlgorithms exposes the writable array", T_ENV, PO, "AllowedAlgorithms = Array.AsReadOnly(_algorithms);", "AllowedAlgorithms = _algorithms;")
M("N20", "policy: AllowedGeneratorVersions exposes the writable array", T_ENV, PO, "AllowedGeneratorVersions = Array.AsReadOnly(_generatorVersions);", "AllowedGeneratorVersions = _generatorVersions;")
M("N21", "AEAD open: non-tag failure not zeroed before it propagates", T_AEAD, AC, "            CryptographicOperations.ZeroMemory(plaintext);\n            throw;", "            throw;")
M("N22", "AEAD open: non-tag failure swallowed as authentication failure", T_AEAD, AC, "            CryptographicOperations.ZeroMemory(plaintext);\n            throw;", "            CryptographicOperations.ZeroMemory(plaintext);\n            return false;")
M("N23", "AEAD open: tag-mismatch handler uses the broader CryptographicException", T_AEAD, AC, "catch (AuthenticationTagMismatchException)", "catch (CryptographicException)")
M("N24", "chain buffer: observer invoked before zeroing", T_CBC, CE, "            CryptographicOperations.ZeroMemory(chain);\n            chainObserver?.Invoke(chain);", "            chainObserver?.Invoke(chain);\n            CryptographicOperations.ZeroMemory(chain);")
M("N25", "chain buffer not zeroed in finally (observer sees the live chain)", T_CBC, CE, "            CryptographicOperations.ZeroMemory(chain);\n            chainObserver", "            chainObserver")
M("N26", "chain buffer: only half zeroed", T_CBC, CE, "            CryptographicOperations.ZeroMemory(chain);\n            chainObserver", "            CryptographicOperations.ZeroMemory(chain[..8]);\n            chainObserver")
M("N27", "layer padding failure: observer receives the plaintext buffer before zeroing", T_ZERO, IL, "                CryptographicOperations.ZeroMemory(plaintext);\n                _observer?.Invoke(\"Layer.PaddingFailure\", plaintext);", "                _observer?.Invoke(\"Layer.PaddingFailure\", plaintext);\n                CryptographicOperations.ZeroMemory(plaintext);")

# ---------------------------------------------------------------- M07 security review fixes (F1 double fetch, F3 OutOfMemoryException)
M("F101", "F1: salt for the inner layer re-read from the caller's envelope after the tag", "EnvelopeDoubleFetchTests", EC,
  "var salt = headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength);", "var salt = envelope.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength);")
M("F102", "F1: seed for the inner layer re-read from the caller's envelope after the tag", "EnvelopeDoubleFetchTests", EC,
  "var seed = headerBytes.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength);", "var seed = envelope.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength);")
M("F103", "F1: K_A salt read from the caller's envelope instead of the snapshot", T_ENV, EC,
  "DclKeySchedule.DeriveAeadKey(masterKey, headerBytes.Slice(EnvelopeHeader.SaltOffset", "DclKeySchedule.DeriveAeadKey(masterKey, envelope.Slice(EnvelopeHeader.SaltOffset")
M("F301", "F3: OutOfMemoryException after authentication translated to DecryptionFailedException", "EnvelopeOutOfMemoryTests", EC,
  "            catch (Exception ex) when (ex is not OutOfMemoryException)\n            {\n                context.BufferObserver", "            catch (Exception ex)\n            {\n                context.BufferObserver")
MM("F302", "F3: OutOfMemoryException in the inner encrypt translated to InvalidOperationException", "EnvelopeOutOfMemoryTests", [
    (EC, "            catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))\n            {\n                throw new InvalidOperationException(\"The inner layer failed.\");\n            }\n\n            Trace",
         "            catch (Exception ex) when (!IsCallerCancellation(ex, cancellationToken))\n            {\n                throw new InvalidOperationException(\"The inner layer failed.\");\n            }\n\n            Trace")])
M("F303", "F3: OutOfMemoryException in GetPayloadLength translated to InvalidOperationException", "EnvelopeOutOfMemoryTests", EC,
  "        catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))\n        {\n            throw new InvalidOperationException(\"The inner layer failed.\");\n        }\n\n        if",
  "        catch (Exception ex) when (!IsCallerCancellation(ex, cancellationToken))\n        {\n            throw new InvalidOperationException(\"The inner layer failed.\");\n        }\n\n        if")

# Scope (cost): only the most security-relevant mutations are run. The definitions above stay in the file (the full list can be re-enabled with MUT_ALL=1).
KEEP = {
    "K01", "K02", "K03", "K04", "K05", "K06", "K08", "K09", "K11", "K12", "K15", "K16", "K17", "K20", "K21", "K22", "K23",  # key schedule: labels, endianness, omissions, first-vs-last, PRK, mode/aead binding, n bound
    "E01", "E02", "E04", "E07", "E09", "E17", "E27",  # engine: IV xor, IV, previous block, padding length / value / validation
    "C48", "C49", "C50", "C51", "C52", "C55",  # ORDER: inner steps before the AEAD open, continue after tag failure, fallback, buffer returned on failure
    "C28", "C33", "C35", "C37", "C38",  # AAD: magic+version, salt, seed excluded, empty AAD, re-serialized header
    "H01", "H05", "H11", "H18", "H22", "H33",  # header: magic, mode, flags, seed-zero, payload-length check, total length
    "C02", "C06", "C67", "C68", "C69", "F101", "F102", "F103", "F301", "F302", "F303",  # master key length (decrypt), plaintext cap, constant nonce / constant salt / reused salt
}
if not os.environ.get("MUT_ALL"):
    MUTATIONS = [m for m in MUTATIONS if m[0] in KEEP]
    assert len(MUTATIONS) == len(KEEP), sorted(KEEP - {m[0] for m in MUTATIONS})

# ---------------------------------------------------------------------------------------- equivalence arguments
# A mutation is EQUIVALENT only with a written argument. Everything else that survives is a TEST GAP.
EQUIVALENT = {
    "E30": "`< 1` still rejects length 0, and lengths 1 to 15 are rejected by the % 16 clause of the same condition, so the accepted set is unchanged (checked by M07MutationGapTests.RemovePadding_rejects_an_empty_and_a_short_buffer)",
    "C27": "the mode-1 (identity) inner layer clears the seed region after this write (IdentityInnerLayer.Encrypt calls seed.Clear()), so the envelope is byte-identical",
    "C31": "the flags byte is always 0 after EnvelopeHeader.Parse (any other value is rejected before authentication), so excluding it from the AAD on both sides authenticates the same information",
    "C56": "observed, not proved: the BCL AesGcm/ChaCha20Poly1305 classes already clear the output on a tag mismatch (erratum E8); the explicit zero is defense in depth and not test-covered",
    "A09": "same as C56 for the wrapper's own zero in the tag-mismatch handler (erratum E8)",
    "C57": "result is assigned only after the inner layer returned and is followed only by CopyTo and return, so it is always null when the catch runs",
    "C79": "the output array is never returned after the throw and is unreachable; zeroing it is defense in depth only",
    "C73": "K_A is a stack buffer; its zeroing is not observable without a seam that would expose key bytes (erratum E14); code-review property",
    "C74": "as C73 (K_A in TryAuthenticate)",
    "L05": "the IV is a stack buffer; zeroing not observable without a key-exposing seam (erratum E14)",
    "L06": "as L05 (decrypt)",
    "L07": "pipeline disposal zeroes the pinned round-key copies inside the pipeline, which is internal to DclInnerLayer and not exposed (erratum E14)",
    "L08": "as L07 (decrypt)",
    "L09": "round keys are a stack buffer; zeroing not observable without a key-exposing seam (erratum E14)",
    "L10": "K_T is a stack buffer; zeroing not observable without a key-exposing seam (erratum E14)",
    "L11": "the finally block still zeroes K_T; removing the early zero changes only how long K_T lives on the stack",
    "E45": "with remaining == 16 the full-block branch and the partial-block branch copy the same 16 bytes",
    "H30": "MaxPayloadLength + 1 is not a multiple of 16, so the added value is rejected by the % 16 clause of the same expression",
    "H44": "unreachable through the public API (erratum E4): the parser accepts only generator version 4 for mode 2 and DecryptionPolicy accepts only {4}; kept as defense in depth",
    "N06": "at exactly PooledLimit = 2^24 bytes ArrayPool returns an exact 2^24-byte array, so the buffer has the same size either way; only whether it goes back to the pool differs (not observable by a test)",
    "N09": "the payload buffer is still zeroed and released in finally; only the live-set peak (memory) changes, while the allocation-count test measures bytes allocated, which are identical (erratum E3); memory property not test-covered",
    "N23": "the only CryptographicException a test can provoke from AesGcm/ChaCha20Poly1305.Decrypt is AuthenticationTagMismatchException (erratum E7); a broader catch differs only for platform faults that cannot be injected",
    "A02": "environment-bound: ChaCha20Poly1305.IsSupported is true on the test platform, so hard-wiring true is indistinguishable here (an unsupported-platform run would kill it)",
    "A03": "environment-bound as A02 (AesGcm.IsSupported is true on the test platform)",
    "A04": "environment-bound as A02 (the guard only matters where ChaCha20-Poly1305 is unsupported)",
    "A05": "environment-bound as A04",
    "E23": "functionally equivalent: an early exit on the first mismatching pad byte returns the same accept/reject verdict for every input; only the running time "
           "depends on the data. The check runs only after the AEAD tag verified, so no attacker-controlled input reaches it (no padding oracle). The intended "
           "constant-time structure is therefore NOT verified by any test; it is a code-review property only",
    "E24": "functionally equivalent for the same reason as E23 (break after the pad region: same verdict, data-dependent timing only); constant time is not test-covered",
    "C38": "EnvelopeHeader.Parse already enforces a canonical header (magic DCLX, version 0, flags 0, generator version fixed by the mode, payload length equal to the "
           "total length minus 106); every other header byte (mode, aeadId, salt, nonce, seed) is copied into the re-serialization, so for every header that "
           "reaches TryAuthenticate the re-serialized AAD is byte-identical to the original and no input can distinguish the two",
}
# Candidates that are NOT in KEEP but are equivalent / environment-bound, for the record (see docs/crypto/data/m07_mutations_summary.md): C31 (flags are always 0
# after Parse), C57 (result is still null in that catch), C59 (new byte[-1] throws inside the same try), C27 (the identity layer clears the seed afterwards),
# E30 (lengths 1..15 are rejected by the %16 clause), E45 (remaining == 16 gives the same block through either branch), H30 (limit + 1 is not a multiple of 16),
# E23/E24 (same result, only timing differs), C79 (the output array is unreachable after the throw), K-level stack zeroization (L05-L11, C73, C74: unobservable).


def read(p):
    return open(p, encoding="utf-8", newline="").read()


def write(p, t):
    open(p, "w", encoding="utf-8", newline="").write(t)


def norm(original, s):
    return s.replace("\n", "\r\n") if "\r\n" in original else s


def apply_edits(tree, edits):
    """Applies every edit (each old text exactly once in the CURRENT text of its file); returns {path: original} or None."""
    originals = {}
    for rel, old, new in edits:
        path = os.path.join(tree, rel)
        current = read(path)
        originals.setdefault(path, read(path) if path not in originals else originals[path])
        if current.count(norm(current, old)) != 1:
            for p, o in originals.items():
                write(p, o)
            return None
        write(path, current.replace(norm(current, old), norm(current, new), 1))
    return originals


def run_tests(dotnet, tests, env, build_timeout=600, test_timeout=600):
    b = subprocess.run([dotnet, "build", "-c", "Release", "-nologo"], cwd=tests, env=env, capture_output=True, text=True, timeout=build_timeout)
    bout = b.stdout + b.stderr
    if b.returncode != 0 or re.search(r"error (CS|xUnit|CA|IDE)\d+", bout):
        errs = sorted(set(re.findall(r"error \w+\d+: [^\r\n\[]*", bout)))[:2]
        return "BUILD-ERROR", None, None, "; ".join(errs)
    t = subprocess.run([dotnet, "test", "-c", "Release", "--no-build"], cwd=tests, env=env, capture_output=True, text=True, timeout=test_timeout)
    out = t.stdout + t.stderr
    total, failed = re.search(r"total: (\d+)", out), re.search(r"failed: (\d+)", out)
    if not total:
        return "INVALID-RUN", None, None, out[-600:]
    names = sorted(set(re.findall(r"^\s*failed ([^\r\n(]+?)(?: \(|\r?$)", out, re.M)))
    if t.returncode != 0 and failed and int(failed.group(1)) > 0:
        return "DETECTED", total.group(1), failed.group(1), names
    return "SURVIVED", total.group(1), failed.group(1) if failed else "?", names


def short_names(names):
    out = sorted({".".join(n.split(".")[-2:]) if isinstance(n, str) else str(n) for n in names})
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    workers = 1
    if "--workers" in sys.argv:
        workers = max(1, min(6, int(sys.argv[sys.argv.index("--workers") + 1])))
        args = [a for a in args if a != str(workers)]
    repo, work, dotnet = args[0], args[1], args[2]
    results_file = args[3] if len(args) > 3 else None
    only = os.environ.get("MUT_ONLY")
    selected = [m for m in MUTATIONS if not only or m[0] in only.split(",")]
    if "--check" in sys.argv:
        bad = 0
        for mid, desc, exp, edits in selected:
            ok = True
            current = {}
            for rel, old, new in edits:
                text = current.get(rel) or read(os.path.join(repo, rel))
                n = text.count(norm(text, old))
                if n != 1:
                    ok = False
                    print(f"BAD {mid} {rel} (occurrences={n})")
                else:
                    current[rel] = text.replace(norm(text, old), norm(text, new), 1)
            bad += not ok
        print(f"{len(selected)} mutations, {bad} not applicable, {len({m[0] for m in selected})} unique ids")
        sys.exit(1 if bad else 0)
    ignore = lambda d, names: [n for n in names if n in ("bin", "obj", ".git", ".claude", "TestResults")]
    trees = []
    for i in range(workers):
        t = os.path.join(work, "tree" if i == 0 else f"tree{i + 1}")
        if os.path.exists(t):
            shutil.rmtree(t)
        for sub in (os.path.join("src", "DCL.Cryptography"), os.path.join("tests", "DCL.Cryptography.Tests")):
            shutil.copytree(os.path.join(repo, sub), os.path.join(t, sub), ignore=ignore)
        # The M07 mutants concern DCL.Cryptography only: a half-finished or unrelated CLI project (src/DCL.Cli) and its tests are dropped from the COPY (never from the repository).
        cli_tests = os.path.join(t, "tests", "DCL.Cryptography.Tests", "Cli")
        if os.path.isdir(cli_tests):
            shutil.rmtree(cli_tests)
        csproj = os.path.join(t, "tests", "DCL.Cryptography.Tests", "DCL.Cryptography.Tests.csproj")
        text = read(csproj)
        write(csproj, re.sub(r"[ \t]*<ProjectReference Include=\"[^\"]*DCL\.Cli[^\"]*\" />\r?\n", "", text))
        for f in os.listdir(repo):  # solution / global.json / Directory.* files, if the repository root has them
            if f in ("global.json", "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "nuget.config") or f.endswith(".sln") or f.endswith(".slnx"):
                shutil.copy(os.path.join(repo, f), t)
        trees.append(t)
    env = dict(os.environ)
    env["DOTNET_ROOT"] = os.path.dirname(dotnet)
    env["PATH"] = os.path.dirname(dotnet) + os.pathsep + env["PATH"]
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env.pop("DCL_RUN_M07_LARGE", None)
    tests = lambda t: os.path.join(t, "tests", "DCL.Cryptography.Tests")
    status, total, failed, out = run_tests(dotnet, tests(trees[0]), env, 1200, 900)
    assert status == "SURVIVED" and failed == "0", "baseline must be green before mutating: " + status + str(out)[-2000:]
    log = [f"BASELINE: unmutated copy green (tests={total}, failed=0)"]
    print(log[0], flush=True)
    for t in trees[1:]:
        run_tests(dotnet, tests(t), env, 1200, 900)
    q, results, lock = queue.Queue(), {}, threading.Lock()
    for m in selected:
        q.put(m)

    def worker(tree):
        while True:
            try:
                mid, desc, exp, edits = q.get_nowait()
            except queue.Empty:
                return
            originals = apply_edits(tree, edits)
            if originals is None:
                line = f"{mid} | {desc} | expected: {exp} | NOT-APPLIED"
            else:
                started = time.time()
                try:
                    st, tot, fail, info = run_tests(dotnet, tests(tree), env)
                    if st == "DETECTED":
                        line = f"{mid} | {desc} | expected: {exp} | DETECTED (tests={tot}, failed={fail}) | killed by: {'; '.join(short_names(info)[:6])}{' ...' if len(short_names(info)) > 6 else ''} | {time.time() - started:.0f}s"
                    elif st == "SURVIVED":
                        res = f"SURVIVED (equivalent mutant: {EQUIVALENT[mid]})" if mid in EQUIVALENT else "SURVIVED (TEST GAP)"
                        line = f"{mid} | {desc} | expected: {exp} | {res} (tests={tot}, failed={fail}) | {time.time() - started:.0f}s"
                    else:
                        line = f"{mid} | {desc} | expected: {exp} | {st} {info if isinstance(info, str) else ''}"
                except subprocess.TimeoutExpired:
                    line = f"{mid} | {desc} | expected: {exp} | TIMEOUT (not counted as detected)"
                finally:
                    for p, o in originals.items():
                        write(p, o)
            with lock:
                results[mid] = line
                print(line, flush=True)

    threads = [threading.Thread(target=worker, args=(t,)) for t in trees]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = log + [results[m[0]] for m in selected]
    detected = sum(1 for l in lines if "| DETECTED" in l)
    survived = [l for l in lines if "| SURVIVED" in l]
    other = [l for l in lines if re.search(r"\| (BUILD-ERROR|INVALID-RUN|TIMEOUT|NOT-APPLIED)", l)]
    summary = f"TOTAL {len(selected)}, DETECTED {detected}, SURVIVED {len(survived)} (equivalent {sum('equivalent' in l for l in survived)}, test gap {sum('TEST GAP' in l for l in survived)}), NOT COUNTED {len(other)}"
    print(summary)
    if results_file:
        write(results_file, "\n".join(lines + [summary]) + "\n")


if __name__ == "__main__":
    main()
