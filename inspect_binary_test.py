"""Check the release binary inspection on small synthetic ELF, PE and Mach-O files."""

import contextlib
import io
from pathlib import Path
import struct
import tempfile
import unittest

from scripts.check_rust_deps import TARGETS as RELEASE_TARGETS
from scripts.inspect_binary import TARGETS, inspect, main

LINUX, WINDOWS, MACOS = "x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc", "aarch64-apple-darwin"


def elf(kind=3, machine=62, segments=(2,), tags=(30,)):
    """A header, the program headers (types in `segments`) and one dynamic table with `tags`."""
    table = b"".join(struct.pack("<qQ", tag, 0) for tag in (*tags, 0))
    dynamic_at = 64 + 56 * len(segments)
    header = b"\x7fELF\x02\x01" + bytes(10) + struct.pack("<HHIQQQIHHH", kind, machine, 1, 0, 64, 0, 0, 64, 56,
                                                          len(segments))
    header += bytes(64 - len(header))
    programs = b"".join(struct.pack("<IIQQQQQQ", segment, 4, dynamic_at, 0, 0, len(table), len(table), 8)
                        for segment in segments)
    return header + programs + table


def pe(imports=("KERNEL32.dll", "ntdll.dll"), delayed=(), machine=0x8664, unterminated=False):
    """One section at address 0x1000 holding the import tables and the DLL names.

    `unterminated` appends an import table of one descriptor that the file ends in."""
    section_at, address = 0x400, 0x1000
    names = [*imports, *delayed]
    imports_size = 20 * (len(imports) + 1)
    delayed_size = 32 * (len(delayed) + 1)
    name_addresses, blob = [], b""
    for name in names:
        name_addresses.append(address + imports_size + delayed_size + len(blob))
        blob += name.encode() + b"\0"
    body = b"".join(struct.pack("<IIIII", 1, 0, 0, name_addresses[i], 1) for i in range(len(imports))) + bytes(20)
    body += b"".join(struct.pack("<II24x", 1, name_addresses[len(imports) + i]) for i in range(len(delayed)))
    body += bytes(32) + blob
    directories = [(0, 0)] * 16
    directories[1] = (address, imports_size)
    if unterminated:
        directories[1] = (address + len(body), 40)
        body += struct.pack("<IIIII", 1, 0, 0, name_addresses[0], 1)
    if delayed:
        directories[13] = (address + imports_size, delayed_size)
    optional = struct.pack("<H106xI", 0x20B, 16) + b"".join(struct.pack("<II", *d) for d in directories)
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, len(optional), 0x22)
    section = struct.pack("<8sIIIIIIHHI", b".rdata", len(body), address, len(body), section_at, 0, 0, 0, 0, 0)
    head = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + coff + optional + section
    return head + bytes(section_at - len(head)) + body


def dylib(name, command=0xC):
    text = name.encode() + b"\0"
    size = (24 + len(text) + 7) // 8 * 8
    return struct.pack("<IIIIII", command, size, 24, 0, 0, 0) + text + bytes(size - 24 - len(text))


def macho(cpu=0x0100000C, minimum=(13, 0), platform=1, libraries=("/usr/lib/libSystem.B.dylib",), extra=(),
          kind=2):
    commands = [struct.pack("<IIIIII", 0x32, 24, platform, minimum[0] << 16 | minimum[1] << 8, 27 << 16, 0)]
    commands += [dylib(name) for name in libraries] + list(extra)
    body = b"".join(commands)
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, kind, len(commands), len(body), 0, 0) + body


class InspectBinaryTests(unittest.TestCase):
    def assert_passes(self, data, target):
        self.assertEqual(inspect(data, target)[1], [])

    def assert_violation(self, data, target, text):
        violations = inspect(data, target)[1]
        self.assertTrue(any(text in v for v in violations), f"{text!r} not in {violations}")

    def test_the_targets_are_the_release_targets(self):
        self.assertEqual(set(TARGETS), set(RELEASE_TARGETS))

    def test_elf_must_be_static_pie_for_the_architecture(self):
        self.assert_passes(elf(), LINUX)
        self.assert_passes(elf(machine=183), "aarch64-unknown-linux-musl")
        self.assert_violation(elf(kind=2), LINUX, "not ET_DYN")
        self.assert_violation(elf(machine=183), LINUX, "e_machine")
        self.assert_violation(elf(segments=(3, 2)), LINUX, "PT_INTERP")
        self.assert_violation(elf(tags=(30, 1, 1)), LINUX, "needs 2 shared libraries")
        self.assert_violation(elf(segments=(1,)), LINUX, "no dynamic segment")
        self.assert_violation(b"\x7fELF\x01" + elf()[5:], LINUX, "64-bit")

    def test_pe_imports_only_system_dlls(self):
        self.assert_passes(pe(), WINDOWS)
        self.assert_passes(pe(imports=("bcryptprimitives.dll", "api-ms-win-core-synch-l1-2-0.dll"),
                              delayed=("advapi32.dll",)), WINDOWS)
        self.assert_passes(pe(machine=0xAA64), "aarch64-pc-windows-msvc")
        self.assert_violation(pe(machine=0xAA64), WINDOWS, "machine type")
        for name in ("VCRUNTIME140.dll", "msvcp140.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                     "evil.dll"):
            with self.subTest(name=name):
                self.assert_violation(pe(imports=("kernel32.dll", name)), WINDOWS, name.lower())
                self.assert_violation(pe(delayed=(name,)), WINDOWS, name.lower())
        self.assert_violation(pe(imports=()), WINDOWS, "empty")
        self.assert_violation(pe(unterminated=True), WINDOWS, "malformed")

    def test_macho_must_target_macos_13_and_load_only_system_libraries(self):
        self.assert_passes(macho(libraries=("/usr/lib/libSystem.B.dylib",
                                            "/System/Library/Frameworks/Security.framework/Security")), MACOS)
        self.assert_violation(macho(cpu=0x01000007), MACOS, "CPU type")
        self.assert_violation(macho(minimum=(14, 0)), MACOS, "minimum macOS is 14.0.0")
        self.assert_violation(macho(minimum=(12, 0)), MACOS, "minimum macOS is 12.0.0")
        self.assert_violation(macho(platform=2), MACOS, "not macOS")
        self.assert_violation(macho(kind=6), MACOS, "MH_EXECUTE")
        for name in ("/opt/homebrew/lib/libx.dylib", "@rpath/libx.dylib", "/usr/lib/../local/lib/libx.dylib"):
            with self.subTest(name=name):
                self.assert_violation(macho(libraries=(name,)), MACOS, name)
        # A weak or re-exported library counts too.
        for command in (0x80000018, 0x8000001F, 0x20, 0x80000023):
            self.assert_violation(macho(extra=(dylib("/tmp/x.dylib", command),)), MACOS, "/tmp/x.dylib")
        self.assert_violation(macho(extra=(struct.pack("<IIII", 0x24, 16, 0, 0),)), MACOS, "LC_VERSION_MIN")
        self.assert_violation(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0), MACOS,
                              "0 LC_BUILD_VERSION")
        self.assert_violation(b"\xca\xfe\xba\xbe" + bytes(60), MACOS, "thin")

    def test_a_truncated_or_foreign_file_fails_and_never_raises(self):
        for data, target in ((elf(), LINUX), (pe(), WINDOWS), (macho(), MACOS)):
            for length in range(len(data) - 1):
                # Trailing NUL padding may be cut without losing anything.
                if any(data[length:]):
                    self.assertTrue(inspect(data[:length], target)[1], (target, length))
            for other in (LINUX, WINDOWS, MACOS):
                if other != target:
                    self.assertTrue(inspect(data, other)[1], (target, other))

    def test_main_exits_1_on_a_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "binary")
            for data, status in ((elf(), 0), (elf(segments=(3, 2)), 1)):
                path.write_bytes(data)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["--target", LINUX, str(path)]), status)


if __name__ == "__main__":
    unittest.main()
