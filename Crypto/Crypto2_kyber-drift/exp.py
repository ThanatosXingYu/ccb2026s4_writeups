#!/usr/bin/env python3
"""kyber-drift solver (Python standard library only).

Recover the Kyber-style secret polynomial from the /measure timing oracle,
then decrypt the params ciphertext and verify it with the supplied HMAC tag.

Usage:
    python exp.py <base-url>
"""
import json
import statistics
import sys
import time
import types
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: python exp.py <base-url>")
BASE = sys.argv[1].rstrip("/")
HERE = Path(__file__).resolve().parent
ATTACHMENT = HERE / "附件" / "kyber-drift.zip"
with zipfile.ZipFile(ATTACHMENT) as archive:
    crypto_name = next(
        name for name in archive.namelist() if name.endswith("crypto.py")
    )
    crypto = types.ModuleType("crypto")
    exec(compile(archive.read(crypto_name), crypto_name, "exec"), crypto.__dict__)

SAMPLES = 16
THRESHOLD_NS = 100_000


def request_json(path, body=None, tries=8):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    for attempt in range(tries):
        try:
            req = urllib.request.Request(BASE + path, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if attempt == tries - 1:
                raise
            print(f"[!] request failed ({exc!r}), retrying...", file=sys.stderr)
            time.sleep(2.0 + attempt * 2.0)


def group_means(p, samples=SAMPLES):
    result = request_json("/measure", {"p": p, "samples": samples})
    times = result["times"]
    assert result["g"] == 64 and result["s"] == samples and len(times) == 64 * samples
    return [statistics.mean(times[g * samples:(g + 1) * samples]) for g in range(64)]


def measure_probe(position, value):
    """Return 64 binary indicators: probe every group at one position."""
    vector = [1] * 256
    for i in range(position, 256, 4):
        vector[i] = value
    means = group_means(vector)
    return [1 if m > THRESHOLD_NS else 0 for m in means], means


def describe(bits, means):
    hot = [m for b, m in zip(bits, means) if b]
    cold = [m for b, m in zip(bits, means) if not b]
    def rng(xs):
        return "n/a" if not xs else f"{min(xs):.0f}..{max(xs):.0f} ns"
    return f"trigger={rng(hot)} quiet={rng(cold)}"


def negacyclic_mul(a, b, q):
    """Polynomial multiplication in Z_q[x] / (x^256 + 1)."""
    n = len(a)
    out = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if i + j >= n:
                out[i + j - n] -= ai * bj
            else:
                out[i + j] += ai * bj
    return [x % q for x in out]


def main():
    params = request_json("/params")
    q, n = params["q"], params["n"]
    t, u, v = params["t"], params["u"], params["v"]
    ct, tag = bytes.fromhex(params["ct"]), bytes.fromhex(params["tag"])
    print(f"[*] params: q={q} n={n} version={params['version']} ct={len(ct)}B")

    # Calibration: all-ones input should have no secret-dependent timing.
    baseline = group_means([1] * 256)
    print(f"[*] all-ones baseline: max mean={max(baseline):.1f} ns")

    z_by_pos, w_by_pos = {}, {}
    for pos in range(4):
        z_by_pos[pos], z_raw = measure_probe(pos, 0)
        print(f"[*] zero probe position {pos}: {sum(z_by_pos[pos])} triggers, {describe(z_by_pos[pos], z_raw)}")
        time.sleep(1.0)
        w_by_pos[pos], w_raw = measure_probe(pos, q - 1)
        print(f"[*] -1   probe position {pos}: {sum(w_by_pos[pos])} triggers, {describe(w_by_pos[pos], w_raw)}")
        time.sleep(1.0)

    z = [z_by_pos[i % 4][i // 4] for i in range(n)]
    w = [w_by_pos[i % 4][i // 4] for i in range(n)]

    # (zero-probe, minus-one-probe) -> secret coefficient
    mapping = {(0, 0): 1, (0, 1): 0, (1, 1): -1}
    s = []
    for i in range(n):
        pair = (z[i], w[i])
        if pair not in mapping:
            raise RuntimeError(f"inconsistent timing pair {pair} at coefficient {i}")
        s.append(mapping[pair])

    print(f"[*] recovered s distribution: "
          f"-1:{s.count(-1)} 0:{s.count(0)} +1:{s.count(1)}")
    pairs = {(a, b): sum(1 for x, y in zip(z, w) if (x, y) == (a, b))
             for a in (0, 1) for b in (0, 1)}
    print(f"[*] timing pairs (z,w): {pairs}")

    prod = negacyclic_mul(s, u, q)
    centered = [(v[i] - prod[i]) % q for i in range(n)]
    message = crypto.pack_bits(crypto.decode_bits(centered))
    key = crypto.derive_key(message, t)
    assert crypto.verify(tag, ct, key), "HMAC verification failed"

    flag = crypto.decrypt(ct, key)
    print(f"[+] KEM message: {message.hex()}")
    print(f"[+] session key: {key.hex()}")
    print(f"[+] flag: {flag.decode(errors='replace')}")

    save = {
        "params": params,
        "secret": s,
        "message_hex": message.hex(),
        "key_hex": key.hex(),
        "flag": flag.decode(errors="replace"),
        "zero_triggers_by_pos": {str(k): sum(v) for k, v in z_by_pos.items()},
        "minus_one_triggers_by_pos": {str(k): sum(v) for k, v in w_by_pos.items()},
    }
    (HERE / "result.json").write_text(json.dumps(save, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
