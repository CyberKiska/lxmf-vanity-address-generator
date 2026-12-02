#!/usr/bin/env python3
"""List what could leak a secret through timing in the generated code, and compare it with the record.

The tool builds the command-line tool with the `profiling` profile (the release profile plus debug
information), disassembles it with the pinned toolchain's `llvm-objdump`, and takes as secret-handling
every instruction whose inline call stack passes through secret-handling source code (SECRET_SOURCE
below), and every instruction of a function defined in such a file. In those instructions it reports:

  branch    a conditional branch
  indirect  an indirect jump or call
  indexed   a load or store whose address uses an index register (a possible table lookup)
  divide    a division (variable latency)
  string    a `rep` string instruction (x86-64)
  call      each function called, because the code behind it needs the same review

and, anywhere:

  loop      a conditional branch back over secret-handling instructions (the optimizer sometimes
            drops the inline scope that would mark a loop's own condition as secret-handling)

It does no data-flow analysis: every such instruction is a candidate, and a person decides whether a
secret can reach its condition or index. The reviewed result is recorded in rust/SECURITY-REVIEW.md
as a `ct-baseline` fenced block per target; any difference from it fails the check.

Standard library only. Tools: rustup's pinned toolchain with `llvm-tools` (llvm-objdump, rust-lld);
on macOS also the system `dsymutil`, which rustc runs itself.
"""

import argparse
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
RUST = ROOT / "rust"
RECORD = RUST / "SECURITY-REVIEW.md"

# aarch64-apple-darwin is linked natively. The Linux targets need no cross linker: the whole-program
# (fat LTO) object file is emitted and linked with rust-lld, leaving libc unresolved. That image does
# not run; it only gives every function its own address.
DARWIN = "aarch64-apple-darwin"
CROSS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")

# Source files whose code handles secret bytes, relative paths as `short_path` prints them.
SECRET_SOURCE = re.compile(
    r"^(curve25519-dalek|ed25519-dalek|x25519-dalek|sha2|digest|block-buffer|hybrid-array|subtle|zeroize)"
    r"-\d[^/]*/"
    r"|^core/src/(identity|generator)\.rs$"
    r"|^cli/src/(encode|sidecar)\.rs$")
CRYPTO_CRATES = ("curve25519-dalek", "ed25519-dalek", "x25519-dalek", "sha2", "subtle", "zeroize")

FUNCTION = re.compile(r"^[0-9a-f]+ <(.*)>:$")
INLINE_END = re.compile(r"^; (.+?):(\d+):(\d+): end of (.+) inlined into (.+)$")
INLINE_START = re.compile(r"^; (.+?):(\d+):(\d+): (.+) inlined into (.+)$")
LOCATION = re.compile(r"^; (.+):(\d+)$")
RELOCATION = re.compile(r"^\s+[0-9a-f]+:\s+R_\w+\s+(.+?)(?:[+-]0x[0-9a-f]+)?$")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
BRANCH_TARGET = re.compile(r"(?:^|[\s,])0x([0-9a-f]+)\s+<")
TARGET_NAME = re.compile(r"^(?:\*?0x)?([0-9a-f]+)\s+<(.*?)(?:\+0x[0-9a-f]+)?>$")


class Instruction:
    def __init__(self, address, mnemonic, operands, path, line, frames):
        self.address, self.mnemonic, self.operands = address, mnemonic, operands
        self.path, self.line = path, line
        self.frames = frames  # ((callee, call-site path, call-site line), ...), outermost first
        self.relocation = None
        self.before = ()  # the instructions just before this one, for the report

    def is_secret(self):
        return any(SECRET_SOURCE.search(path) for path in (self.path, *(f[1] for f in self.frames)))


def short_path(path):
    path = re.sub(r"^.*/registry/src/[^/]+/|^.*/rust/vendor/", "", path)
    path = re.sub(r"^/rustc/[0-9a-f]+/", "", path)
    return re.sub(r"^.*/rust/(?=(core|cli|platform|tools)/)", "", path)


def parse(lines):
    """Return {function name: [Instruction]} from `llvm-objdump -d -l --debug-inlined-funcs` output.

    For an empty inline range llvm-objdump prints the "end of" marker before the start marker. Such
    a pair covers no instruction, so an end without a start cancels the next start of the same frame.
    """
    functions, current, path, line, frames, early = {}, None, "?", 0, [], []
    for text in lines:
        text = text.rstrip("\n")
        if match := FUNCTION.match(text):
            current = functions.setdefault(match[1], [])
            path, line, frames, early = "?", 0, [], []
        elif current is None:
            continue
        elif match := INLINE_END.match(text):
            site = (match[4], short_path(match[1]), int(match[2]))
            if site in frames:
                del frames[len(frames) - 1 - frames[::-1].index(site)]
            else:
                early.append(site)
        elif match := INLINE_START.match(text):
            site = (match[4], short_path(match[1]), int(match[2]))
            if site in early:
                early.remove(site)
            else:
                frames.append(site)
        elif match := LOCATION.match(text):
            path, line = short_path(match[1]), int(match[2])
        elif (match := RELOCATION.match(text)) and current:
            current[-1].relocation = match[1]
        elif match := INSTRUCTION.match(text):
            instruction = Instruction(int(match[1], 16), match[2], match[3], path, line, tuple(frames))
            instruction.before = tuple(current[-3:])
            current.append(instruction)
    return functions


def classify(arch, name, instruction, stubs):
    """Return (kind, detail) for a candidate or a call, else None."""
    mnemonic = instruction.mnemonic
    if arch == "aarch64":
        operands = re.sub(r"\s{2,};.*$", "", instruction.operands)
        if mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
            return "branch", mnemonic
        if mnemonic.startswith(("br", "blr")) and mnemonic != "brk":
            return "indirect", mnemonic
        if mnemonic in ("udiv", "sdiv"):
            return "divide", mnemonic
        if mnemonic.startswith(("ld", "st", "prfm", "cas", "swp")) and re.search(
                r"\[[^\]]*,\s*[wx](\d+|zr)\b|\],\s*x\d+", operands):
            return "indexed", mnemonic
        call = mnemonic in ("bl", "b")
        jump = mnemonic == "b"
    else:
        operands = re.sub(r"\s+# .*$", "", instruction.operands)
        call = mnemonic.startswith(("call", "jmp"))
        jump = mnemonic.startswith("jmp")
        if (mnemonic.startswith("j") and not jump) or mnemonic.startswith("loop"):
            return "branch", mnemonic
        if call and operands.startswith("*") and instruction.relocation is None:
            return "indirect", mnemonic
        if re.match(r"v?i?div", mnemonic):
            return "divide", mnemonic
        if mnemonic.startswith("rep"):
            return "string", f"{mnemonic} {operands}"
        if not mnemonic.startswith(("lea", "nop")) and re.search(r"\([^()]*,\s*%\w+(,\s*\d+)?\)", operands):
            return "indexed", mnemonic
    if not call:
        return None
    # A relocation names an external target; one against a section (".text") does not.
    if instruction.relocation and not instruction.relocation.startswith("."):
        return "call", instruction.relocation
    match = TARGET_NAME.match(operands)
    if not match:
        return None
    target = stubs.get(int(match[1], 16), match[2])
    return None if jump and target == name else ("call", target)


def analyze(arch, functions, stubs=None):
    """Return [(function, kind, detail, Instruction)] for the candidates and calls."""
    found = []
    for name, instructions in functions.items():
        if not instructions:
            continue
        first = instructions[0]
        own_file = first.frames[0][1] if first.frames else first.path
        whole = bool(SECRET_SOURCE.search(own_file))
        secret = [i.address for i in instructions if whole or i.is_secret()]
        if not secret:
            continue
        for instruction in instructions:
            result = classify(arch, name, instruction, stubs or {})
            if result is None:
                continue
            if whole or instruction.is_secret():
                found.append((name, *result, instruction))
            elif result[0] == "branch" and (target := BRANCH_TARGET.search(instruction.operands)):
                head = int(target[1], 16)
                if any(head <= address < instruction.address for address in secret):
                    found.append((name, "loop", result[1], instruction))
    return found


def record_lines(found):
    """The stable form that goes into the record: no addresses and no line numbers."""
    counts = Counter(
        " | ".join((kind, detail, "-" if kind == "call" else instruction.path, name))
        for name, kind, detail, instruction in found)
    return sorted(f"{count} | {key}" for key, count in counts.items())


def recorded(text, target):
    match = re.search(rf"^```ct-baseline {re.escape(target)}\n(.*?)^```$", text, re.M | re.S)
    return None if match is None else sorted(filter(None, match[1].splitlines()))


def report(found, functions):
    """The listing a person reviews: every candidate with its address, source line and inline stack."""
    out, last = [], None
    secret = sorted({name for name, code in functions.items() if any(i.is_secret() for i in code)})
    out.append(f"{len(secret)} functions contain secret-handling code:")
    out += [f"  {name}" for name in secret]
    for name, kind, detail, instruction in found:
        if name != last:
            out.append(f"\n== {name}")
            last = name
        if kind == "call":
            out.append(f"  {instruction.address:x} call     {detail}   [{instruction.path}:{instruction.line}]")
            continue
        out += [f"             {i.mnemonic} {i.operands.strip()}" for i in instruction.before]
        out.append(f"  {instruction.address:x} {kind:8} {instruction.mnemonic} {instruction.operands.strip()}"
                   f"   [{instruction.path}:{instruction.line}]")
        out += [f"        in {callee}  (called at {path}:{line})" for callee, path, line in instruction.frames]
    return "\n".join(out) + "\n"


class Tools:
    def __init__(self):
        channel = tomllib.loads((RUST / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        rustc = Path(self.run(["rustup", "which", "--toolchain", channel, "rustc"]).strip())
        self.bin = rustc.parent  # cargo must find this rustc first, not another one on PATH
        sysroot = Path(self.run([str(rustc), "--print", "sysroot"]).strip())
        self.version = self.run([str(rustc), "-Vv"])
        host = re.search(r"^host: (\S+)$", self.version, re.M)[1]
        self.llvm = sysroot / "lib" / "rustlib" / host / "bin"

    @staticmethod
    def run(command, **options):
        return subprocess.run(command, check=True, capture_output=True, text=True, **options).stdout

    def objdump(self, *arguments):
        return self.run([str(self.llvm / "llvm-objdump"), *arguments])


def build(tools, target, work):
    """Build `target` with the profiling profile in `work`; return the image to disassemble."""
    changed = [name for name in os.environ
               if name.endswith("RUSTFLAGS") or name.startswith("CARGO_PROFILE_")]
    if changed:
        sys.exit(f"unset {', '.join(sorted(changed))}: the check must see the code that ships")
    environment = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"),
                       PATH=f"{tools.bin}{os.pathsep}{os.environ['PATH']}")
    command = [str(tools.bin / "cargo"), "build", "--profile", "profiling", "--locked",
               "-p", "lxmf-vanity-cli", "--target", target]
    if target == DARWIN:
        environment["CARGO_PROFILE_PROFILING_SPLIT_DEBUGINFO"] = "packed"
    else:
        # `true` stands in for the linker so that cargo succeeds; rust-lld links the object below.
        environment[f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER"] = shutil.which("true")
        command[1] = "rustc"
        command += ["--bin", "lxmf-vanity", "--", "--emit=obj"]
    subprocess.run(command, check=True, cwd=RUST, env=environment, stdout=sys.stderr)
    output = work / "target" / target / "profiling"
    image = work / "audit"
    if target == DARWIN:
        # llvm-objdump picks up <name>.dSYM next to the image, by the image's file name.
        symbols = (output / "lxmf-vanity.dSYM").resolve() / "Contents" / "Resources" / "DWARF"
        dwarf = work / "audit.dSYM" / "Contents" / "Resources" / "DWARF"
        dwarf.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(next(symbols.iterdir()), dwarf / "audit")
        shutil.copyfile(output / "lxmf-vanity", image)
    else:
        objects = list(output.rglob("lxmf_vanity.o"))
        if len(objects) != 1:
            sys.exit(f"expected one whole-program object file, found {len(objects)}")
        tools.run([str(tools.llvm / "rust-lld"), "-flavor", "gnu", "--unresolved-symbols=ignore-all",
                   "--emit-relocs", "-e", "main", "-o", str(image), str(objects[0])])
    return image


def disassemble(tools, image):
    """Return (arch, functions, {stub address: name}) for an ELF or Mach-O image with debug data."""
    header = image.read_bytes()[:20]
    if header[:4] == b"\xcf\xfa\xed\xfe":
        arch = {0x0100000C: "aarch64", 0x01000007: "x86_64"}[int.from_bytes(header[4:8], "little")]
        listing = tools.objdump("--macho", "--indirect-symbols", str(image))
        stubs = {int(a, 16): name for a, name in re.findall(r"^0x([0-9a-f]+)\s+\d+\s+(\S+)$", listing, re.M)}
    elif header[:4] == b"\x7fELF":
        arch = {0xB7: "aarch64", 0x3E: "x86_64"}[int.from_bytes(header[18:20], "little")]
        stubs = {}
    else:
        sys.exit(f"{image}: neither a 64-bit Mach-O nor an ELF file")
    text = tools.objdump("-d", "-r", "-l", "--no-show-raw-insn", "--demangle",
                         "--debug-inlined-funcs=limits-only", str(image))
    functions = parse(text.splitlines())
    if not any(i.frames and i.is_secret() for code in functions.values() for i in code):
        sys.exit("no inlined secret-handling code found: is the debug information missing?")
    return arch, functions, stubs


def crate_versions():
    packages = tomllib.loads((RUST / "Cargo.lock").read_text())["package"]
    return ", ".join(f"{p['name']} {p['version']}" for p in packages if p["name"] in CRYPTO_CRATES)


SAMPLE_AARCH64 = """\
0000000100000000 <app::run>:
; app::run():
; /w/rust/cli/src/run.rs:10
100000000:     	cbz	x0, 0x100000000 <app::run>
; /rustc/abc/library/core/src/iter/range.rs:1
; /w/rust/cli/src/encode.rs:5:9: <Range>::next inlined into app::encode
; /w/rust/cli/src/run.rs:11:2: app::encode inlined into app::run
; /c/registry/src/index.crates.io-1/zeroize-1.9.2/src/lib.rs:1:1: end of z inlined into app::run
; /c/registry/src/index.crates.io-1/zeroize-1.9.2/src/lib.rs:1:1: z inlined into app::run
100000004:     	b.ne	0x100000000 <app::run>
100000008:     	ldrb	w8, [x1, x2]
10000000c:     	ldrb	w8, [x1, #0x2]
100000010:     	bl	0x100000100 <dyld_stub_binder+0x100000100>
100000014:     	b	0x100000000 <app::run>
; /w/rust/cli/src/run.rs:11:2: end of app::encode inlined into app::run
; /w/rust/cli/src/encode.rs:5:9: end of <Range>::next inlined into app::encode
100000018:     	tbz	w0, #0x0, 0x10000001c <app::run+0x1c>
10000001c:     	cbnz	x9, 0x100000004 <app::run+0x4>
"""

SAMPLE_X86 = """\
0000000000001000 <sub>:
; sub():
; /c/registry/src/index.crates.io-1/curve25519-dalek-5.0.0/src/scalar.rs:1
    1000:      	jne	0x1000 <sub>
    1002:      	movq	(%rax,%rcx,8), %rdx
    1006:      	leaq	(%rax,%rcx,8), %rdx
    100a:      	movq	0x8(%rax), %rdx
    100e:      	cmovneq	%rax, %rdx
    1012:      	callq	*0x10(%rip)             # 0x2000 <x+0x2000>
		0000000000001014:  R_X86_64_GOTPCREL	memcpy-0x4
    1018:      	callq	*%rax
    1019:      	callq	0x3000 <other>
		000000000000101a:  R_X86_64_PLT32	.text+0x2ffc
    101a:      	divq	%rcx
    101d:      	jmp	0x1000 <sub>
"""


def self_test():
    found = analyze("aarch64", parse(SAMPLE_AARCH64.splitlines()), {0x100000100: "_memcmp"})
    # The public cbz and tbz outside the inline range are ignored; the loop branch in core is not.
    # The empty zeroize range (end printed first) does not stay open up to the tbz. The last cbnz
    # branches back over the encoder, so it is reported although it is outside the range itself.
    assert [(kind, detail) for _, kind, detail, _ in found] == [
        ("branch", "b.ne"), ("indexed", "ldrb"), ("call", "_memcmp"), ("loop", "cbnz")], found
    found = analyze("x86_64", parse(SAMPLE_X86.splitlines()))
    assert [(kind, detail) for _, kind, detail, _ in found] == [
        ("branch", "jne"), ("indexed", "movq"), ("call", "memcpy"), ("indirect", "callq"),
        ("call", "other"), ("divide", "divq")], found
    lines = record_lines(found)
    block = "```ct-baseline t\n" + "\n".join(lines) + "\n```\n"
    assert recorded(block, "t") == lines and recorded(block, "other") is None
    print("self-test passed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", choices=(DARWIN, *CROSS), help="build this target and check it")
    parser.add_argument("--binary", type=Path, help="check this unstripped image instead of building one")
    parser.add_argument("--label", help="name of the record block for --binary, e.g. x86_64-unknown-linux-musl")
    parser.add_argument("--report", type=Path, help="write the full candidate listing here")
    parser.add_argument("--print-record", action="store_true", help="print the record block instead of checking")
    parser.add_argument("--work", type=Path, help="keep the build here instead of in a temporary directory")
    parser.add_argument("--self-test", action="store_true", help="test the parser and classifier")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if bool(args.target) == bool(args.binary) or bool(args.binary) != bool(args.label):
        parser.error("give either --target, or --binary with --label")

    tools = Tools()
    with tempfile.TemporaryDirectory() as temporary:
        work = (args.work or Path(temporary)).resolve()
        work.mkdir(parents=True, exist_ok=True)
        image = args.binary or build(tools, args.target, work)
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        arch, functions, stubs = disassemble(tools, image)

    label = args.target or args.label
    found = analyze(arch, functions, stubs)
    kinds = Counter(kind for _, kind, _, _ in found)
    print(f"target: {label}\n{tools.version.splitlines()[0]}\ncrates: {crate_versions()}\nimage sha256: {digest}",
          file=sys.stderr)
    print("candidates: " + ", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items())), file=sys.stderr)
    if args.report:
        args.report.write_text(report(found, functions), encoding="utf-8")
    lines = record_lines(found)
    if args.print_record:
        print(f"```ct-baseline {label}", *lines, "```", sep="\n")
        return 0
    expected = recorded(RECORD.read_text(encoding="utf-8"), label)
    if expected is None:
        print(f"{RECORD.name} has no record for {label}: review the --report output first", file=sys.stderr)
        return 1
    added, removed = Counter(lines) - Counter(expected), Counter(expected) - Counter(lines)
    for sign, difference in (("+", added), ("-", removed)):
        for line in sorted(difference.elements()):
            print(f"{sign} {line}", file=sys.stderr)
    if added or removed:
        print("generated code differs from the record: review it (rust/SECURITY-REVIEW.md)", file=sys.stderr)
        return 1
    print(f"{label}: generated code matches the reviewed record")
    return 0


if __name__ == "__main__":
    sys.exit(main())
