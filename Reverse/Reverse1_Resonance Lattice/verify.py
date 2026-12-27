#!/usr/bin/env python3
"""Verify the Resonance Lattice payload against the bundled challenge."""

import hashlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTACHMENT = HERE / "附件" / "ResonanceLatticeV2.zip"
WORK_ROOT = ROOT / ".ctf-work" / "tmp"

EXPECTED_CHALLENGE_SHA256 = (
    "bec88173babfebe18466bf9ad150fe49"
    "eb76dceda9bc75d94b27b9e9c600d840"
)
EXPECTED_TEXT_SHA256 = (
    "c9e3e76dddc5acfe421cf007a08ddbe4"
    "7b218dc10471bbbe0c8a964afbee850f"
)
EXPECTED_RECORD_BODY_PREFIX = "7b6859241e36716e"
PAYLOAD = (
    "7d42126ff8d8291b"
    "939426ae4a818a2b"
    "5138717b000f5439"
    "fb9ae2acbc000000"
    "7cfb0a000169b900"
    "78b7236beb2305c5"
    "83d09bb46ea6b781"
    "7736efffb2f07a40"
)


def extract_and_validate(directory):
    with zipfile.ZipFile(ATTACHMENT) as archive:
        data = archive.read("challenge")
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_CHALLENGE_SHA256:
        raise RuntimeError(f"challenge hash mismatch: {digest}")

    text = data[0x10C0:0x10C0 + 0x899ED]
    if hashlib.sha256(text).hexdigest() != EXPECTED_TEXT_SHA256:
        raise RuntimeError("text hash mismatch")

    body_len = int.from_bytes(data[0x8B2A0:0x8B2A8], "little")
    body = data[0x8B2B0:0x8B2B0 + body_len]
    if (
        hashlib.sha256(body).hexdigest()[:16]
        != EXPECTED_RECORD_BODY_PREFIX
    ):
        raise RuntimeError("record table digest mismatch")

    binary = directory / "challenge"
    binary.write_bytes(data)
    binary.chmod(0o755)
    return binary


def run_linux(binary):
    if Path("/flag").is_file():
        return subprocess.run(
            [str(binary)],
            input=(PAYLOAD + "\n").encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=binary.parent,
            check=False,
        ).stdout.decode("utf-8", "replace")
    raise RuntimeError("local /flag is not available; run with Docker")


def run_docker(directory):
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is required to verify the Linux ELF")
    script = (
        "printf 'flag{LOCAL_TEST_OK}\\n' > /flag; "
        f"printf '%s\\n' '{PAYLOAD}' | ./challenge"
    )
    return subprocess.run(
        [
            docker,
            "run",
            "--rm",
            "-v",
            f"{directory}:/w",
            "-w",
            "/w",
            "alpine:3.20",
            "sh",
            "-c",
            script,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    ).stdout.decode("utf-8", "replace")


def main():
    if len(PAYLOAD) != 128:
        raise RuntimeError("invalid payload length")
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="resonance-", dir=WORK_ROOT) as name:
        directory = Path(name)
        binary = extract_and_validate(directory)
        if platform.system() == "Linux" and Path("/flag").is_file():
            output = run_linux(binary)
        else:
            output = run_docker(directory)
    print(f"payload={PAYLOAD}")
    print(output, end="")
    match = re.search(r"flag\{[^}\r\n]+\}", output)
    if not match:
        raise RuntimeError("verification failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
