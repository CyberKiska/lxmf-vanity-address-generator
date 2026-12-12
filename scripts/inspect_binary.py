#!/usr/bin/env python3
"""Check the linkage of a built release binary by parsing its headers.

    python3 scripts/inspect_binary.py --target TRIPLE BINARY

Linux (ELF): a static position-independent executable for the target's architecture, with no program
interpreter and no shared library. Windows (PE): the target's machine type, and imports only from the
system DLLs below, so the Visual C++ runtime and the Universal CRT are linked statically. macOS
(Mach-O): a thin arm64 executable for macOS with the deployment target below, loading only system
libraries.

Prints what it found. Exits 1 on any violation, including a file it cannot parse. These are checks of
the headers, not of the running program. Standard library only.
"""

import argparse
from pathlib import Path
import struct
import sys

TARGETS = {
    "x86_64-unknown-linux-musl": ("elf", 62),
    "aarch64-unknown-linux-musl": ("elf", 183),
    "x86_64-pc-windows-msvc": ("pe", 0x8664),
    "aarch64-pc-windows-msvc": ("pe", 0xAA64),
    "aarch64-apple-darwin": ("macho", 0x0100000C),
}
# DLLs that are part of every supported Windows. Anything else fails until it is reviewed.
SYSTEM_DLLS = {
    "kernel32.dll",           # files, console, threads, memory: std and the platform crate
    "ntdll.dll",              # NtCreateFile, NtSetInformationFile: the platform crate and std file I/O
    "bcryptprimitives.dll",   # ProcessPrng, the OS random generator: std and getrandom
    "advapi32.dll",           # registry and access-token calls that std may use
    "ws2_32.dll",             # sockets, if the linker keeps any of std::net
    "userenv.dll",            # user-profile directory lookup in std
}
# API sets (api-ms-win-*) are system redirections too, except the ones of the Universal CRT.
API_SET = "api-ms-win-"
CRT_API_SET = "api-ms-win-crt-"
SYSTEM_LIBRARIES = ("/usr/lib/", "/System/Library/")
MACOS_MINIMUM = (13, 0, 0)
# LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
DYLIB_COMMANDS = (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023)


def unpack(layout, data, offset):
    return struct.unpack_from("<" + layout, data, offset)


def text_at(data, offset):
    """The NUL-terminated string at offset."""
    return data[offset:data.index(b"\0", offset)].decode("ascii", "replace")


def check_elf(data, machine):
    """Return (facts, violations)."""
    if data[:6] != b"\x7fELF\x02\x01":
        return [], ["not a little-endian 64-bit ELF file"]
    violations = []
    kind, found = unpack("HH", data, 16)
    if kind != 3:
        violations.append(f"e_type is {kind}, not ET_DYN (3): not position-independent")
    if found != machine:
        violations.append(f"e_machine is {found}, expected {machine}")
    table = unpack("Q", data, 32)[0]
    size, count = unpack("HH", data, 54)
    if size != 56 or not count:
        return [], violations + ["no 64-bit program header table"]
    dynamic = None
    for index in range(count):
        kind, _, offset, _, _, filesize = unpack("IIQQQQ", data, table + index * size)
        if kind == 3:
            violations.append("has a program interpreter (PT_INTERP)")
        elif kind == 2:
            dynamic = (offset, filesize)
    if dynamic is None:
        return [], violations + ["no dynamic segment (PT_DYNAMIC): not a static position-independent executable"]
    needed = 0
    for offset in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        tag = unpack("qQ", data, offset)[0]
        if tag == 0:
            break
        needed += tag == 1
    if needed:
        violations.append(f"needs {needed} shared libraries (DT_NEEDED)")
    return ["ELF: static position-independent executable, no interpreter, no shared libraries"], violations


def check_pe(data, machine):
    if data[:2] != b"MZ":
        return [], ["not a PE file (no MZ header)"]
    header = unpack("I", data, 0x3C)[0]
    if data[header:header + 4] != b"PE\0\0":
        return [], ["not a PE file (no PE signature)"]
    violations = []
    found, section_count = unpack("HH", data, header + 4)
    if found != machine:
        violations.append(f"machine type is {found:#06x}, expected {machine:#06x}")
    optional_size = unpack("H", data, header + 20)[0]
    optional = header + 24
    if unpack("H", data, optional)[0] != 0x20B:
        return [], violations + ["not a PE32+ optional header"]
    directories = unpack("I", data, optional + 108)[0]
    sections = [unpack("8xIIII", data, optional + optional_size + 40 * index) for index in range(section_count)]

    def file_offset(address):
        for _, start, length, position in sections:
            if start <= address < start + length:
                return address - start + position
        raise ValueError(f"address {address:#x} is in no section")

    names = set()
    # (data directory, descriptor size, offset of the name's address): imports, delay-load imports.
    for index, size, name_at in ((1, 20, 12), (13, 32, 4)):
        if index >= directories:
            continue
        address = unpack("I", data, optional + 112 + 8 * index)[0]
        if not address:
            continue
        entry = file_offset(address)
        # unpack, not a slice: a table that runs off the file is an error, not the end of the table.
        while any(unpack(f"{size}s", data, entry)[0]):
            names.add(text_at(data, file_offset(unpack("I", data, entry + name_at)[0])).lower())
            entry += size
    if not names:
        violations.append("the import table is empty")
    for name in sorted(names):
        if name not in SYSTEM_DLLS and not (name.startswith(API_SET) and not name.startswith(CRT_API_SET)):
            violations.append(f"imports {name}, which is not an allowed system DLL")
    return ["PE imports: " + ", ".join(sorted(names))], violations


def version(value):
    return (value >> 16, value >> 8 & 0xFF, value & 0xFF)


def check_macho(data, cpu):
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return [], ["not a thin 64-bit little-endian Mach-O file"]
    violations = []
    found, _, kind, count = unpack("IIII", data, 4)
    if found != cpu:
        violations.append(f"CPU type is {found:#x}, expected {cpu:#x}")
    if kind != 2:
        violations.append(f"file type is {kind}, not MH_EXECUTE (2)")
    offset, libraries, builds = 32, [], []
    for _ in range(count):
        command, size = unpack("II", data, offset)
        if size < 8 or offset + size > len(data):
            raise ValueError("load command outside the file")
        if command == 0x32:  # LC_BUILD_VERSION: platform, minos, sdk
            builds.append(unpack("III", data, offset + 8))
        elif command == 0x24:
            violations.append("has the old LC_VERSION_MIN_MACOSX instead of LC_BUILD_VERSION")
        elif command in DYLIB_COMMANDS:
            libraries.append(text_at(data[offset:offset + size], unpack("I", data, offset + 8)[0]))
        offset += size
    facts = []
    if len(builds) != 1:
        violations.append(f"{len(builds)} LC_BUILD_VERSION commands, expected one")
    else:
        platform, minimum, sdk = builds[0]
        shown, shown_sdk = (".".join(map(str, version(v))) for v in (minimum, sdk))
        facts.append(f"Mach-O: platform {platform}, minimum macOS {shown}, SDK {shown_sdk}")
        if platform != 1:
            violations.append(f"build platform is {platform}, not macOS (1)")
        if version(minimum) != MACOS_MINIMUM:
            violations.append(f"minimum macOS is {shown}, expected {'.'.join(map(str, MACOS_MINIMUM))}")
    for name in libraries:
        if not name.startswith(SYSTEM_LIBRARIES) or ".." in name.split("/"):
            violations.append(f"loads {name}, which is not a system library")
    facts.append("Mach-O libraries: " + ", ".join(libraries))
    return facts, violations


def inspect(data, target):
    """Return (facts, violations) for the bytes of a binary built for target."""
    kind, machine = TARGETS[target]
    check = {"elf": check_elf, "pe": check_pe, "macho": check_macho}[kind]
    try:
        return check(data, machine)
    except (struct.error, ValueError, OverflowError) as exc:
        return [], [f"malformed {kind} file: {exc}"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", required=True, choices=sorted(TARGETS))
    parser.add_argument("binary", type=Path)
    args = parser.parse_args(argv)
    facts, violations = inspect(args.binary.read_bytes(), args.target)
    for fact in facts:
        print(fact)
    for violation in violations:
        print(f"{args.binary.name}: {violation}", file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
