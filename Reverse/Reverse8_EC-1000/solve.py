#!/usr/bin/env python3
"""Solve EC-1000 from the bundled ELF and print the final flag."""

import itertools
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


MASK = 0xFFFFFFFF
FNV_OFFSET = 0x811C9DC5
FNV_PRIME = 0x01000193
ROTATE_SEED = 0x5DEECE66
ROTATE_MULT = 0x9E3779B1
INV_FNV_PRIME = pow(FNV_PRIME, -1, 1 << 32)
ALPHABET = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
TARGET_HASH = 0x03E9EA99
TARGET_ROTATE = 0xEF9B1B88

SPEECH = "芹菜榴莲企鹅酱油蚂蚁骆驼蜡烛"
CALIBRATION = "367C3DA1D4055E3297D477F376D0B7B0"
DICTIONARY = "61732-rnoiv-jaio"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTACHMENT = HERE / "附件" / "EC-1000.zip"
WORK_ROOT = ROOT / ".ctf-work" / "tmp"
sys.stdout.reconfigure(encoding="utf-8")


def rol32(value, count):
    count &= 31
    return ((value << count) | (value >> ((32 - count) & 31))) & MASK


def ror32(value, count):
    count &= 31
    return ((value >> count) | (value << ((32 - count) & 31))) & MASK


def forward(state_hash, state_rotate, char):
    state_hash = ((state_hash ^ char) * FNV_PRIME) & MASK
    state_rotate = (
        state_rotate + ROTATE_MULT * char
    ) & MASK
    state_rotate = rol32(state_rotate, char) ^ state_hash
    return state_hash, state_rotate


def backward(state_hash, state_rotate, char):
    rotate_before_xor = state_rotate ^ state_hash
    rotate_before_rotate = ror32(rotate_before_xor, char)
    previous_rotate = (
        rotate_before_rotate - ROTATE_MULT * char
    ) & MASK
    previous_hash = (
        ((state_hash * INV_FNV_PRIME) & MASK) ^ char
    )
    return previous_hash, previous_rotate


def solve_response_code():
    forward_states = {}
    for chars in itertools.product(ALPHABET, repeat=4):
        state_hash, state_rotate = FNV_OFFSET, ROTATE_SEED
        for char in chars:
            state_hash, state_rotate = forward(
                state_hash, state_rotate, char
            )
        forward_states[(state_hash << 32) | state_rotate] = bytes(chars)

    for reverse_chars in itertools.product(ALPHABET, repeat=4):
        state_hash, state_rotate = TARGET_HASH, TARGET_ROTATE
        for char in reverse_chars:
            state_hash, state_rotate = backward(
                state_hash, state_rotate, char
            )
        prefix = forward_states.get((state_hash << 32) | state_rotate)
        if prefix is not None:
            return (prefix + bytes(reversed(reverse_chars))).decode()
    raise RuntimeError("response code not found")


def run_binary(binary, lines):
    stdin = ("\n".join(lines) + "\n").encode()
    if platform.system() == "Linux":
        binary.chmod(binary.stat().st_mode | 0o111)
        return subprocess.run(
            [str(binary)],
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=binary.parent,
            check=False,
        ).stdout.decode("utf-8", "replace")

    relative = binary.relative_to(ROOT).as_posix()
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is required to run the Linux ELF on this host")
    command = [
        docker,
        "run",
        "--rm",
        "-i",
        "-v",
        f"{ROOT}:/w",
        "-w",
        f"/w/{Path(relative).parent.as_posix()}",
        "alpine:3.20",
        "./EC1000_linux_x86_64",
    ]
    return subprocess.run(
        command,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    ).stdout.decode("utf-8", "replace")


def main():
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    response = solve_response_code()
    with tempfile.TemporaryDirectory(prefix="ec1000-", dir=WORK_ROOT) as temporary:
        with zipfile.ZipFile(ATTACHMENT) as archive:
            archive.extractall(temporary)
        binary = next(Path(temporary).rglob("EC1000_linux_x86_64"))
        output = run_binary(
            binary,
            [response, SPEECH, CALIBRATION, DICTIONARY],
        )
        print(output, end="")
        match = re.search(r"FLAG:\s*(flag\{[^}\r\n]+\})", output)
        if not match:
            raise RuntimeError("final flag not found")
        print(f"\nresponse_code={response}")
        print(f"flag={match.group(1)}")


if __name__ == "__main__":
    main()
