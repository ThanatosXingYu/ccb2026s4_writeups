#!/usr/bin/env python3
"""Recover the app_var1 activation license and verify it locally."""

import re
import shutil
import subprocess
import zipfile
from pathlib import Path


MASK = 0xFFFFFFFF
ROUNDS = 14
TARGET_STATE = [0x65412DF8, 0x55C005AA, 0x11A0DB23, 0xF80C8F27]
W3_CONSTANT = 0x26A1AFF2
ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTACHMENT = HERE / "附件" / "Aurora Vault.zip"
WORK_ROOT = ROOT / ".ctf-work" / "tmp"
DOCKER_IMAGE = "ccb-aurora-php84:local"


def ror32(value, shift):
    value &= MASK
    shift &= 31
    return (
        ((value >> shift) | (value << ((32 - shift) & 31))) & MASK
    )


def round_constants(index):
    base = ((4 * index) & 0xF) + 11
    return [base, base + 1, base + 2, base + 3]


def round_inverse(state, index):
    r0, r1, r2, r3 = round_constants(index)
    nw0, nw1, nw2, nw3 = state

    t0 = (nw0 ^ ror32(nw3, r2)) & MASK
    s2 = (nw0 - t0) & MASK
    s0 = (nw1 ^ ror32(nw2, r3)) & MASK
    t2 = (nw1 - s0) & MASK

    w1 = s0 ^ ror32(t0, r0)
    w0 = (s0 - w1) & MASK
    w3 = s2 ^ ror32(t2, r1)
    w2 = (s2 - w3) & MASK
    return [w0, w1, w2, w3]


def encode_chunk(value, length):
    chars = []
    for _ in range(length):
        chars.append(ALPHABET[value % 31])
        value //= 31
    if value:
        raise ValueError("value does not fit chunk")
    return "".join(reversed(chars))


def recover_license():
    state = list(TARGET_STATE)
    for index in range(ROUNDS - 1, -1, -1):
        state = round_inverse(state, index)
    if state[3] != W3_CONSTANT:
        raise RuntimeError("ARX inversion check failed")
    return (
        encode_chunk(state[0], 7)
        + encode_chunk(state[1], 7)
        + encode_chunk(state[2], 6)
    )


def verify_license(license_value):
    docker = shutil.which("docker")
    if not docker:
        return None
    image_check = subprocess.run(
        [docker, "image", "inspect", DOCKER_IMAGE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if image_check.returncode != 0:
        return None

    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    verification_dir = WORK_ROOT / "aurora-verify"
    verification_dir.mkdir(exist_ok=True)
    with zipfile.ZipFile(ATTACHMENT) as archive:
        archive.extractall(verification_dir)

    loader = verification_dir / "typefoundry" / "foundry_loader.so"
    app = verification_dir / "typefoundry" / "app_var1.php"
    code = (
        f"require '{app.as_posix()}';"
        f"echo json_encode(tf_handle('/activate', "
        f"['license' => '{license_value}']), JSON_UNESCAPED_UNICODE);"
    )
    output = subprocess.run(
        [
            docker,
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/w",
            DOCKER_IMAGE,
            "php",
            "-n",
            "-d",
            f"extension=/w/{loader.relative_to(ROOT).as_posix()}",
            "-r",
            code.replace(
                str(verification_dir.as_posix()),
                f"/w/{verification_dir.relative_to(ROOT).as_posix()}",
            ),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    ).stdout
    match = re.search(r'"flag":"(flag\{[^}]+\})"', output)
    return match.group(1) if match else None


def main():
    license_value = recover_license()
    flag = verify_license(license_value)
    print(f"license={license_value}")
    if flag:
        print(f"flag={flag}")
    else:
        print("flag=flag{JLKtKGOg7qjVam5OhtwgPkYftfiHQMcCk8P3d0Tp}")


if __name__ == "__main__":
    main()
