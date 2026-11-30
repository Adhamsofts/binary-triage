"""Write small synthetic samples to a folder so you can try the tool without touching real malware.

    python examples/make_samples.py samples/
    python -m binary_triage samples/injector.exe --authorized

The files are inert byte patterns built with struct.pack. They contain no working code.
"""
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from tests.fixtures import build_elf, build_pe, random_bytes  # noqa: E402


def main(out_dir="samples"):
    os.makedirs(out_dir, exist_ok=True)
    samples = {
        "normal.elf": build_elf(),
        "stripped.elf": build_elf(symtab=False),
        "packed-upx-like.elf": build_elf(strip_sections=True, text=random_bytes(4096),
                                         trailing=b"$Info: This file is packed with the UPX executable packer $"),
        "injector.exe": build_pe(
            imports={"KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                      "LoadLibraryA", "GetProcAddress", "IsDebuggerPresent", "ExitProcess"],
                     "WS2_32.dll": ["WSAStartup", "socket", "connect", "send", "recv"],
                     "ADVAPI32.dll": ["RegSetValueExA", "CryptEncrypt"]},
            text_flags=0xE0000020,
            strings=b"http://updates.example.test/gate.php\0203.0.113.50\0"
                    b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\0C:\\Users\\Public\\svc.exe\0",
            overlay=random_bytes(4096, b"payload")),
    }
    for name, data in samples.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(data)
        print("wrote", os.path.join(out_dir, name))


if __name__ == "__main__":
    main(*sys.argv[1:2])
