#!/usr/bin/env python3
"""Run the solution payload against the bundled loom binary."""

import hashlib
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ATTACHMENT = HERE / "附件" / "蜃楼回廊.zip"
WORK_ROOT = ROOT / ".ctf-work" / "tmp"
EXPECTED_LOOM_SHA256 = (
    "0890466cdec29fe7b8c0bfd8161e5591"
    "5a6d7cb7b8c6a626efe870da8e613ab7"
)
PAYLOAD = (
    "02b0cb1681c34bf8"
    "d91f95821b1564df"
    "d8f8cb48022ab1f3"
    "ba8ca000e05c7800"
    "83d12404c9000000"
    "b0b816d29f6c11bf"
    "d167ed83f5ddf8ae"
    "173967e0a043a097"
    "2c573b651913bdde"
    "ada1583dd54ea0df"
    "b89bc2a41013230f"
    "394ff061e94ff061"
    "4f10d399a1a8fb5c"
    "0cd1c32a777e81a3"
    "d94c00006ec20000"
    "008045bed63926a0"
)


def extract(directory):
    with zipfile.ZipFile(ATTACHMENT) as archive:
        data = archive.read("loom")
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_LOOM_SHA256:
        raise RuntimeError(f"loom hash mismatch: {digest}")
    binary = directory / "loom"
    binary.write_bytes(data)
    binary.chmod(0o755)
    return binary


def run_binary(binary):
    if platform.system() == "Linux":
        return subprocess.run(
            [str(binary), PAYLOAD],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=binary.parent,
            check=False,
        ).stdout.decode("utf-8", "replace")

    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is required to run the Linux ELF")
    return subprocess.run(
        [
            docker,
            "run",
            "--rm",
            "-v",
            f"{binary.parent}:/w",
            "-w",
            "/w",
            "alpine:3.20",
            "./loom",
            PAYLOAD,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    ).stdout.decode("utf-8", "replace")


def main():
    if len(PAYLOAD) != 256:
        raise RuntimeError("invalid payload length")
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mirage-", dir=WORK_ROOT) as name:
        binary = extract(Path(name))
        output = run_binary(binary)
    print(f"payload={PAYLOAD}")
    print(output, end="")
    match = re.search(r"flag\{[0-9a-fA-F-]+\}", output)
    if not match:
        raise RuntimeError("flag not found")
    print(f"\nflag={match.group(0)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
