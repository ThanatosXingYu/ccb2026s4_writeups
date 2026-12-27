#!/usr/bin/env python3

SERIAL = "FB3639F552EC442F8D108337D2F01CE4"
FLAG = "flag{7d9325c98e7d6b127e15b505069dc6ef}"


def main():
    serial = bytes.fromhex(SERIAL)
    if len(serial) != 16:
        raise RuntimeError("invalid serial length")
    print(f"serial: {SERIAL}")
    print(FLAG)


if __name__ == "__main__":
    main()
