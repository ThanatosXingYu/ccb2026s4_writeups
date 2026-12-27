#!/usr/bin/env python3
"""Complete solver for EBBTIDE.

Dependencies:
    pip install fpylll cryptography
"""

import csv
import hashlib
import hmac
import json
import math
import random
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fpylll import BKZ, CVP, IntegerMatrix, LLL


HERE = Path(__file__).resolve().parent
DEFAULT_ZIP = HERE / "附件" / "折潮 · EBBTIDE.zip"
FNV_OFFSET = 0x811C9DC5
FNV_PRIME = 0x01000193


def fnv1a(values):
    state = FNV_OFFSET
    for value in values:
        state = ((state ^ (value & 0xFFFFFFFF)) * FNV_PRIME) & 0xFFFFFFFF
    return state


def fnv1a_add(data):
    state = FNV_OFFSET
    for value in data:
        state = (state * FNV_PRIME + value) & 0xFFFFFFFF
    return state


def int8(values):
    return bytes(value & 0xFF for value in values)


def center(value, modulus):
    value %= modulus
    return value - modulus if value > modulus // 2 else value


def chacha20_decrypt(key, nonce, ciphertext):
    nonce16 = b"\x01\0\0\0" + nonce
    decryptor = Cipher(algorithms.ChaCha20(key, nonce16), mode=None).decryptor()
    return decryptor.update(ciphertext)


def decrypt_vault(raw, key, name):
    nonce, ciphertext, tag = raw[:12], raw[12:-16], raw[-16:]
    enc_key = hashlib.sha256(f"tide_{name}/k".encode() + key).digest()
    mac_key = hashlib.sha256(f"tide_{name}/m".encode() + key).digest()
    expected = hmac.new(mac_key, raw[:-16], hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected, tag):
        raise RuntimeError(f"{name} HMAC verification failed")
    return chacha20_decrypt(enc_key, nonce, ciphertext)


def receipt(previous_key, label, verdict, secret, kdf_text):
    return hashlib.shake_256(
        previous_key
        + label
        + struct.pack("<I", verdict)
        + secret
        + kdf_text
    ).digest(32)


def decode_gauges(base):
    stations = [
        ("north", 0, 0, 86),
        ("south", 86, 1, 85),
        ("tailrace", 171, 0, 85),
    ]
    result = {}
    bad = set()
    for lock in "ABC":
        word = 0
        for station, offset, polarity, bit_count in stations:
            rows = list(csv.DictReader(open(base / f"{lock}_{station}.csv", encoding="utf-8")))
            values = [float(row["water_cm"]) for row in rows]
            marks = [i for i, value in enumerate(values) if value < 21 or value > 79]
            stride = marks[1] - marks[0]
            if any(marks[i + 1] - marks[i] != stride for i in range(len(marks) - 1)):
                raise RuntimeError("non-uniform gauge sampling")
            digest = hashlib.sha256(f"EBBTIDE/{lock}/{station}".encode()).digest()
            mask = int.from_bytes(digest[:16], "big") & ((1 << bit_count) - 1)
            state = 0
            for bit_index in range(bit_count):
                value = values[marks[0] + bit_index * stride]
                if value > 999:
                    bad.add(bit_index)
                else:
                    state ^= int(value > 50)
                bit = (state ^ polarity) ^ ((mask >> bit_index) & 1)
                if bit:
                    word |= 1 << (offset + bit_index)
        result[lock] = word.to_bytes(32, "big")
    return result, sorted(bad)


def acd_candidates(xs):
    adjacency = [set() for _ in xs]
    for i in range(len(xs)):
        for j in range(i + 1, len(xs)):
            if math.gcd(xs[i], xs[j]).bit_length() > 100:
                adjacency[i].add(j)
                adjacency[j].add(i)

    clusters = []
    seen = set()
    for start in range(len(xs)):
        if start in seen:
            continue
        stack = [start]
        seen.add(start)
        cluster = []
        while stack:
            node = stack.pop()
            cluster.append(node)
            for neighbor in adjacency[node]:
                if neighbor not in seen:
                    seen.add(neighbor)
                    stack.append(neighbor)
        clusters.append(cluster)

    candidates = []
    for cluster in clusters:
        divisor = 0
        for index in cluster:
            divisor = math.gcd(divisor, xs[index])
        values = [xs[index] // divisor for index in cluster]
        radius = 1 << 112
        size = len(values)
        basis = IntegerMatrix(size, size)
        basis[0, 0] = radius
        for column in range(1, size):
            basis[0, column] = values[column]
            basis[column, column] = -values[0]
        LLL.reduction(basis, delta=0.99)
        for row in range(size):
            first = abs(int(basis[row, 0]))
            quotient = first // radius
            if quotient == 0:
                continue
            prime = (values[0] + quotient // 2) // quotient
            remainder = abs(values[0] - quotient * prime)
            if remainder.bit_length() <= 115:
                modulus = prime * divisor
                if modulus.bit_length() in range(250, 260):
                    candidates.append(modulus.to_bytes(32, "big"))
    return list(dict.fromkeys(candidates))


def recover_calibration(base):
    params = json.loads((base / "params.json").read_text(encoding="utf-8"))
    binding = params["calibration_binding"]["value"]
    gauges, bad = decode_gauges(base)
    candidates = {}
    for lock in "ABC":
        records = json.loads((base / f"acd_{lock}.json").read_text(encoding="utf-8"))
        candidates[lock] = acd_candidates([int(value) for value in records["xs"]])

    for a_a in candidates["A"]:
        for a_b in candidates["B"]:
            for a_c in candidates["C"]:
                material = b"EBBTIDE/cal"
                for lock, modulus in zip("ABC", (a_a, a_b, a_c)):
                    material += gauges[lock] + modulus
                if hashlib.sha256(material).hexdigest() == binding:
                    return (a_a, a_b, a_c), bad
    raise RuntimeError("calibration binding not matched")


def solve_stage1(base, moduli, bad):
    q = 2897
    observations = json.loads((base / "lwe_gate.json").read_text(encoding="utf-8"))["b"]
    salt = hashlib.sha256(b"".join(moduli)).digest()[:16]
    matrix_bytes = hashlib.shake_256(salt + b"EBBTIDE/lwe1/A").digest(56 * 32 * 2)
    matrix = [
        [
            int.from_bytes(
                matrix_bytes[(row * 32 + column) * 2:(row * 32 + column) * 2 + 2],
                "little",
            )
            % q
            for column in range(32)
        ]
        for row in range(56)
    ]
    key_bytes = hashlib.shake_256(salt + b"EBBTIDE/lwe1/W").digest(56 * 8)
    keys = [int.from_bytes(key_bytes[i * 8:i * 8 + 8], "little") for i in range(56)]
    clean = [row for row in range(56) if row not in set(bad)]
    order = [row for row in sorted(range(56), key=lambda row: keys[row]) if row in clean]
    weights = {row: 1 << (position // 6) for position, row in enumerate(order)}

    selected = [row for row in clean if weights[row] <= 32]
    count, scale = len(selected), 256
    dimension = count + 33
    basis = IntegerMatrix(dimension, dimension)
    for index, row in enumerate(selected):
        basis[index, index] = q * scale // weights[row]
    for column in range(32):
        for index, row in enumerate(selected):
            basis[count + column, index] = matrix[row][column] * scale // weights[row]
        basis[count + column, count + column] = scale
    for index, row in enumerate(selected):
        basis[-1, index] = observations[row] * scale // weights[row]
    basis[-1, -1] = 2 * scale
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=30, max_loops=12))

    for row in range(dimension):
        vector = [int(basis[row, column]) for column in range(dimension)]
        if abs(vector[-1]) != 2 * scale:
            continue
        sign = -1 if vector[-1] > 0 else 1
        vector = [sign * value for value in vector]
        if not all(value % scale == 0 for value in vector[count:count + 32]):
            continue
        secret = [value // scale for value in vector[count:count + 32]]
        if not all(-2 <= value <= 2 for value in secret):
            continue
        valid = True
        for clean_row in clean:
            error = center(
                observations[clean_row]
                - sum(matrix[clean_row][j] * secret[j] for j in range(32)),
                q,
            )
            if abs(error) > 2 * weights[clean_row]:
                valid = False
                break
        if valid:
            return secret
    raise RuntimeError("stage 1 LWE did not converge")


def solve_hnp(records, modulus, use_differences=False, scale_bits=108):
    if use_differences:
        t0, u0 = records[0]
        t_values = [(t - t0) % modulus for t, _ in records[1:]]
        u_values = [(u - u0) % modulus for _, u in records[1:]]
    else:
        t_values = [t for t, _ in records]
        u_values = [u for _, u in records]

    count = len(t_values)
    scale = 1 << scale_bits
    basis = IntegerMatrix(count + 1, count + 1)
    for index in range(count):
        basis[index, index] = modulus * scale
        basis[count, index] = t_values[index] * scale
    basis[count, count] = 1
    LLL.reduction(basis, delta=0.99)
    target = [value * scale for value in u_values] + [0]
    vector = CVP.closest_vector(basis, target)
    return vector[-1] % modulus


def recover_vault2(base, key2, kdf_text):
    plaintext = decrypt_vault((base / "vault2.bin").read_bytes(), key2, "vault2")
    modulus = (1 << 127) - 1
    records = [
        (
            int.from_bytes(plaintext[0x18 + i * 32:0x18 + i * 32 + 16], "big"),
            int.from_bytes(plaintext[0x18 + i * 32 + 16:0x18 + i * 32 + 32], "big"),
        )
        for i in range(16)
    ]
    d2 = solve_hnp(records, modulus, use_differences=False, scale_bits=108)
    h_values = [center(t * d2 - u, modulus) for t, u in records]

    q, n, m = struct.unpack_from("<III", plaintext, 0x218)
    matrix = [list(struct.unpack_from("<48I", plaintext, 0x224 + i * 48 * 4)) for i in range(m)]
    observations = list(struct.unpack_from("<56I", plaintext, 0x2C24))
    state = fnv1a(h_values)
    bounds = []
    for _ in range(60):
        state = (state * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        bounds.append(2 << ((state >> 16) % 5))

    scale = 64
    dimension = m + n + 1
    basis = IntegerMatrix(dimension, dimension)
    for row in range(m):
        basis[row, row] = q * (scale // bounds[row])
    for column in range(n):
        for row in range(m):
            basis[m + column, row] = matrix[row][column] * (scale // bounds[row])
        basis[m + column, m + column] = scale
    for row in range(m):
        basis[-1, row] = observations[row] * (scale // bounds[row])
    basis[-1, -1] = 2 * scale
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=25, max_loops=12))

    x2 = None
    for row in range(dimension):
        vector = [int(basis[row, column]) for column in range(dimension)]
        if abs(vector[-1]) != 2 * scale:
            continue
        sign = -1 if vector[-1] > 0 else 1
        vector = [sign * value for value in vector]
        if not all(value % scale == 0 for value in vector[m:m + n]):
            continue
        candidate = [value // scale for value in vector[m:m + n]]
        if not all(-15 <= value <= 15 for value in candidate):
            continue
        errors = [
            center(
                observations[i]
                - sum(matrix[i][j] * candidate[j] for j in range(n)),
                q,
            )
            for i in range(m)
        ]
        if all(abs(errors[i]) <= bounds[i] for i in range(m)):
            x2 = candidate
            break
    if x2 is None:
        raise RuntimeError("vault2 LWE did not converge")

    key3 = hashlib.sha256(
        b"tide_s3"
        + key2
        + d2.to_bytes(16, "big")
        + int8(x2)
        + kdf_text
    ).digest()
    return d2, x2, key3


def recover_lpn(records):
    random.seed(0xEBB71DE)
    for _ in range(10000):
        sample = random.sample(records, 64)
        rows = [value | ((label & 1) << 64) for value, label in sample]
        rank = 0
        pivots = []
        singular = False
        for column in range(64):
            pivot = next((r for r in range(rank, 64) if (rows[r] >> column) & 1), None)
            if pivot is None:
                singular = True
                break
            rows[rank], rows[pivot] = rows[pivot], rows[rank]
            for r in range(64):
                if r != rank and ((rows[r] >> column) & 1):
                    rows[r] ^= rows[rank]
            pivots.append(column)
            rank += 1
        if singular:
            continue
        mask = 0
        for r, column in enumerate(pivots):
            if (rows[r] >> 64) & 1:
                mask |= 1 << column
        mismatches = sum(((value & mask).bit_count() & 1) != label for value, label in records)
        if mismatches < 100:
            return mask
    raise RuntimeError("LPN information-set decoding failed")


def recover_vault3(base, key3, kdf_text):
    plaintext = decrypt_vault((base / "vault3.bin").read_bytes(), key3, "vault3")
    count, record_size = struct.unpack_from("<II", plaintext, 4)
    records = []
    for index in range(count):
        low, high, label = struct.unpack_from("<III", plaintext, 12 + index * record_size)
        records.append((low | (high << 32), label))
    mask = recover_lpn(records)

    q, n, m = struct.unpack_from("<III", plaintext, 0x300C)
    matrix = [list(struct.unpack_from("<52I", plaintext, 0x3018 + i * 52 * 4)) for i in range(m)]
    observations = list(struct.unpack_from("<60I", plaintext, 0x60D8))
    scale = 32
    dimension = m + n + 1
    basis = IntegerMatrix(dimension, dimension)
    for row in range(m):
        basis[row, row] = q * scale
    for column in range(n):
        for row in range(m):
            basis[m + column, row] = matrix[row][column] * scale
        basis[m + column, m + column] = scale
    for row in range(m):
        basis[-1, row] = observations[row] * scale
    basis[-1, -1] = 2 * scale
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=30, max_loops=12))

    x3 = None
    errors = None
    for row in range(dimension):
        vector = [int(basis[row, column]) for column in range(dimension)]
        if abs(vector[-1]) != 2 * scale:
            continue
        sign = -1 if vector[-1] > 0 else 1
        vector = [sign * value for value in vector]
        if not all(value % scale == 0 for value in vector[m:m + n]):
            continue
        candidate = [value // scale for value in vector[m:m + n]]
        if not all(-15 <= value <= 15 for value in candidate):
            continue
        candidate_errors = [
            center(
                observations[i]
                - sum(matrix[i][j] * candidate[j] for j in range(n)),
                q,
            )
            for i in range(m)
        ]
        if max(map(abs, candidate_errors)) <= 32:
            x3 = candidate
            errors = candidate_errors
            break
    if x3 is None:
        raise RuntimeError("vault3 LWE did not converge")

    state = fnv1a_add(mask.to_bytes(8, "little")) ^ 0x6E4A19D3
    bounds = []
    for _ in range(60):
        state = (state * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        bounds.append(2 << ((state >> 16) % 5))
    if not all(abs(errors[i]) <= bounds[i] for i in range(60)):
        raise RuntimeError("vault3 bounds check failed")

    verdict = fnv1a([abs(value) for value in errors]) ^ (mask & 0xFFFFFFFF) ^ (mask >> 32)
    secret = mask.to_bytes(8, "big") + int8(x3)
    r3 = receipt(key3, b"EBBTIDE/R3", verdict, secret, kdf_text)
    key4 = hashlib.sha256(b"tide_s4" + key3 + r3 + kdf_text).digest()
    return mask, x3, key4, verdict


def recover_vault4(base, key4, verdict3, kdf_text):
    plaintext = decrypt_vault((base / "vault4.bin").read_bytes(), key4, "vault4")
    q, n, m = struct.unpack_from("<III", plaintext, 4)
    observations = list(struct.unpack_from("<56I", plaintext, 16))
    matrix_bytes = hashlib.shake_256(key4 + b"EBBTIDE/lwe4/A").digest(56 * 32 * 2)
    matrix = [
        [
            int.from_bytes(matrix_bytes[(i * 32 + j) * 2:(i * 32 + j) * 2 + 2], "little") % q
            for j in range(32)
        ]
        for i in range(56)
    ]
    key_bytes = hashlib.shake_256(key4 + b"EBBTIDE/lwe4/W").digest(56 * 8)
    keys = [int.from_bytes(key_bytes[i * 8:i * 8 + 8], "little") for i in range(56)]

    digest = hashlib.shake_256(struct.pack("<I", verdict3) + b"EBBTIDE/p4idx").digest(64)
    bad = []
    for offset in range(0, 48, 2):
        value = int.from_bytes(digest[offset:offset + 2], "little") % 56
        if value not in bad:
            bad.append(value)
        if len(bad) == 8:
            break
    clean = [row for row in range(56) if row not in set(bad)]
    order = sorted(clean, key=lambda row: keys[row])
    weights = {row: 1 << (position // 6) for position, row in enumerate(order)}
    for row in bad:
        weights[row] = 1 << (keys[row] & 7)

    selected = [row for row in clean if weights[row] <= 32]
    count, scale, secret_scale = len(selected), 256, 170
    dimension = count + 33
    basis = IntegerMatrix(dimension, dimension)
    for index, row in enumerate(selected):
        basis[index, index] = q * scale // weights[row]
    for column in range(32):
        for index, row in enumerate(selected):
            basis[count + column, index] = matrix[row][column] * scale // weights[row]
        basis[count + column, count + column] = secret_scale
    for index, row in enumerate(selected):
        basis[-1, index] = observations[row] * scale // weights[row]
    basis[-1, -1] = 2 * scale
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=25, max_loops=12))

    x4 = None
    errors = None
    for row in range(dimension):
        vector = [int(basis[row, column]) for column in range(dimension)]
        if abs(vector[-1]) != 2 * scale:
            continue
        sign = -1 if vector[-1] > 0 else 1
        vector = [sign * value for value in vector]
        if not all(value % secret_scale == 0 for value in vector[count:count + 32]):
            continue
        candidate = [value // secret_scale for value in vector[count:count + 32]]
        if not all(-3 <= value <= 3 for value in candidate):
            continue
        candidate_errors = [
            center(
                observations[i]
                - sum(matrix[i][j] * candidate[j] for j in range(32)),
                q,
            )
            for i in range(56)
        ]
        if all(abs(candidate_errors[i]) <= 2 * weights[i] for i in clean):
            x4 = candidate
            errors = candidate_errors
            break
    if x4 is None:
        raise RuntimeError("vault4 LWE did not converge")

    verdict = fnv1a(
        sum(([errors[i], weights[i]] for i in range(56)), []) + x4
    )
    r4 = receipt(key4, b"EBBTIDE/R4", verdict, int8(x4), kdf_text)
    key5 = hashlib.sha256(b"tide_s5" + key4 + r4 + kdf_text).digest()
    return x4, key5


def recover_vault5(base, key5, kdf_text, x4):
    plaintext = decrypt_vault((base / "vault5.bin").read_bytes(), key5, "vault5")
    u_values = list(struct.unpack_from("<12I", plaintext, 4))
    squares = list(struct.unpack_from("<12Q", plaintext, 52))
    offsets = {math.isqrt(value) - u_values[i] for i, value in enumerate(squares)}
    if len(offsets) != 1:
        raise RuntimeError("vault5 square offsets are inconsistent")
    s5 = offsets.pop()

    m1, m2, t1, t2 = struct.unpack_from("<4Q", plaintext, 148)
    groups = [list(struct.unpack_from("<32Q", plaintext, 180 + i * 256)) for i in range(4)]
    a1, a2, b1, b2 = groups
    bounds = [abs(value) + 1 for value in x4]
    weights = [12 // value for value in bounds]
    rhs1 = (t1 - sum(b1[i] * x4[i] for i in range(32))) % m1
    rhs2 = (t2 - sum(b2[i] * x4[i] for i in range(32))) % m2
    basis = IntegerMatrix(35, 35)
    for index in range(32):
        basis[index, index] = weights[index]
        basis[index, 32] = a1[index] % m1
        basis[index, 33] = a2[index] % m2
    basis[32, 32] = m1
    basis[33, 33] = m2
    basis[34, 32] = rhs1
    basis[34, 33] = rhs2
    basis[34, 34] = 1
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=25, max_loops=12))

    x5 = None
    for row in range(35):
        vector = [int(basis[row, column]) for column in range(35)]
        if abs(vector[34]) != 1 or vector[32] != 0 or vector[33] != 0:
            continue
        sign = -1 if vector[34] > 0 else 1
        scaled = [sign * value for value in vector[:32]]
        if not all(scaled[i] % weights[i] == 0 for i in range(32)):
            continue
        candidate = [scaled[i] // weights[i] for i in range(32)]
        if all(abs(candidate[i]) <= bounds[i] for i in range(32)):
            x5 = candidate
            break
    if x5 is None:
        raise RuntimeError("vault5 lattice did not converge")

    hash_state = fnv1a([value + s5 for value in u_values] + x5)
    verdict = ((hash_state ^ s5) * FNV_PRIME) & 0xFFFFFFFF
    r5 = receipt(key5, b"EBBTIDE/R5", verdict, int8(x5), kdf_text)
    key6 = hashlib.sha256(b"tide_s6" + key5 + r5 + kdf_text).digest()
    return x5, r5, key6


def recover_vault6(base, key6, key2, r5, moduli, kdf_text):
    plaintext = decrypt_vault((base / "vault6.bin").read_bytes(), key6, "vault6")
    modulus = (1 << 127) - 1
    records = [
        (
            int.from_bytes(plaintext[22 + i * 32:22 + i * 32 + 16], "big"),
            int.from_bytes(plaintext[22 + i * 32 + 16:22 + i * 32 + 32], "big"),
        )
        for i in range(16)
    ]
    d6 = solve_hnp(records, modulus, use_differences=True, scale_bits=106)
    t0, u0 = records[0]
    deltas = [0]
    for t, u in records[1:]:
        deltas.append(center((t - t0) * d6 - (u - u0), modulus))

    state = fnv1a(deltas) ^ int.from_bytes(r5[28:32], "big")
    weights = []
    for _ in range(60):
        state = (state * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        weights.append(1 << ((state >> 16) % 5))

    q, n, m = struct.unpack_from("<III", plaintext, 534)
    matrix = [list(struct.unpack_from("<52I", plaintext, 546 + i * 52 * 4)) for i in range(m)]
    observations = list(struct.unpack_from("<60I", plaintext, 13026))
    scale = 32
    dimension = m + n + 1
    basis = IntegerMatrix(dimension, dimension)
    for row in range(m):
        basis[row, row] = q * scale
    for column in range(n):
        for row in range(m):
            basis[m + column, row] = matrix[row][column] * scale
        basis[m + column, m + column] = scale
    for row in range(m):
        basis[-1, row] = observations[row] * scale
    basis[-1, -1] = 2 * scale
    LLL.reduction(basis, delta=0.99)
    BKZ.reduction(basis, BKZ.Param(block_size=30, max_loops=12))

    x6 = None
    errors = None
    for row in range(dimension):
        vector = [int(basis[row, column]) for column in range(dimension)]
        if abs(vector[-1]) != 2 * scale:
            continue
        sign = -1 if vector[-1] > 0 else 1
        vector = [sign * value for value in vector]
        if not all(value % scale == 0 for value in vector[m:m + n]):
            continue
        candidate = [value // scale for value in vector[m:m + n]]
        if not all(-15 <= value <= 15 for value in candidate):
            continue
        candidate_errors = [
            center(
                observations[i]
                - sum(matrix[i][j] * candidate[j] for j in range(n)),
                q,
            )
            for i in range(m)
        ]
        if all(abs(candidate_errors[i]) <= 2 * weights[i] for i in range(m)):
            x6 = candidate
            errors = candidate_errors
            break
    if x6 is None:
        raise RuntimeError("vault6 LWE did not converge")

    archive = (base / "archive.enc").read_bytes()
    for rs_mismatches in range(15):
        values = deltas + [rs_mismatches]
        for index in range(60):
            values.extend((errors[index], weights[index]))
        values.extend(x6)
        values.extend(weights)
        verdict = fnv1a(values)
        r6 = receipt(key6, b"EBBTIDE/R6", verdict, int8(x6), kdf_text)
        final_key = hashlib.sha256(
            b"tide_final" + key2 + key6 + r6 + kdf_text
        ).digest()[:16]
        final_iv = hashlib.sha256(
            b"tide_final_iv" + key2 + key6 + b"".join(moduli) + kdf_text
        ).digest()[:16]
        mac_key = hashlib.sha256(b"tide_ar_m" + final_key).digest()
        expected = hmac.new(mac_key, archive[:-16], hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(expected, archive[-16:]):
            continue
        decryptor = Cipher(algorithms.AES(final_key), modes.CBC(final_iv)).decryptor()
        flag = decryptor.update(archive[:-16]) + decryptor.finalize()
        padding = flag[-1]
        if flag[-padding:] != bytes([padding]) * padding:
            raise RuntimeError("invalid PKCS#7 padding")
        return flag[:-padding], d6, x6
    raise RuntimeError("archive HMAC did not match any RS mismatch count")


def main():
    archive_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_ZIP
    with tempfile.TemporaryDirectory(prefix="ebbtide-") as temporary:
        base = Path(temporary)
        with zipfile.ZipFile(archive_path) as bundle:
            bundle.extractall(base)

        kdf_text = hashlib.sha256((base / "tide_verify").read_bytes()[:0xA611]).digest()
        moduli, bad = recover_calibration(base)
        x1 = solve_stage1(base, moduli, bad)
        key2 = hashlib.sha256(
            b"tide_s2" + b"".join(moduli) + int8(x1) + kdf_text
        ).digest()

        d2, x2, key3 = recover_vault2(base, key2, kdf_text)
        mask, x3, key4, verdict3 = recover_vault3(base, key3, kdf_text)
        x4, key5 = recover_vault4(base, key4, verdict3, kdf_text)
        x5, r5, key6 = recover_vault5(base, key5, kdf_text, x4)
        flag, _, _ = recover_vault6(
            base, key6, key2, r5, moduli, kdf_text
        )
        print(f"[+] flag: {flag.decode()}")


if __name__ == "__main__":
    main()
