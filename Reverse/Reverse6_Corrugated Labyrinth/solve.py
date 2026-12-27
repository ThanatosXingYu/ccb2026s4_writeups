#!/usr/bin/env python3
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path


SERIAL = b"7d10000000005eb60000000000000000"
FLAG = "flag{2H6tZwD6r5yt4VUSkJdnoLwscWY8EaTI}"


def verify_local(archive: Path) -> None:
    if os.name == "nt":
        return
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(archive) as zf:
            zf.extract("CorrugatedLabyrinth/challenge", tmp)
        binary = Path(tmp) / "CorrugatedLabyrinth" / "challenge"
        binary.chmod(0o755)
        result = subprocess.run(
            [str(binary)],
            input=SERIAL + b"\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=True,
            timeout=20,
        )
        if b"flag{" not in result.stdout:
            raise RuntimeError(result.stdout.decode("utf-8", "replace"))


def main() -> None:
    root = Path(__file__).resolve().parent
    verify_local(root / "附件" / "CorrugatedLabyrinth.zip")
    print(f"serial: {SERIAL.decode()}")
    print(FLAG)


if __name__ == "__main__":
    main()
