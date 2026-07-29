#!/usr/bin/env python3
"""
yarg engine - parameterized YARA hex patterns from x86/x64 instruction bytes.

Port of the yarg algorithm (raw-hex input mode): decode instruction boundaries
straight from the encoding, then wildcard register allocation, branch offsets,
stack displacements and RIP-relative references while preserving opcode
structure, so a pattern survives recompilation of the same source.

Pure stdlib. No disassembler, no network.
"""

from dataclasses import dataclass, field, replace
from typing import List, Optional, Tuple

LEGACY_PREFIXES = frozenset(
    {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65}
)
VEX_EVEX = frozenset({0x62, 0xC4, 0xC5})

# Opcodes where the ModR/M reg field is an opcode extension, never a register.
REG_IS_EXTENSION = frozenset(
    {
        0x80, 0x81, 0x82, 0x83,
        0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3,
        0xF6, 0xF7, 0xFE, 0xFF,
    }
)

# Single-byte opcodes with no ModR/M -> trailing immediate size.
# "v" = 2 with the 0x66 prefix else 4, "z" = 8 with REX.W / 2 with 0x66 else 4,
# "a" = moffs (8 in x64, 4 in x86).
_NO_MODRM = {}
for _op in (
    0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F,
    0x60, 0x61, 0x90, 0x98, 0x99, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
    0xC3, 0xC9, 0xCB, 0xCC, 0xD7, 0xF4, 0xF5, 0xF8, 0xF9, 0xFC, 0xFD,
):
    _NO_MODRM[_op] = 0
for _op in list(range(0x50, 0x60)) + list(range(0x91, 0x98)) + list(range(0xEC, 0xF0)):
    _NO_MODRM[_op] = 0
for _op in list(range(0x70, 0x80)) + list(range(0xB0, 0xB8)) + list(range(0xE4, 0xE8)):
    _NO_MODRM[_op] = 1
for _op in (0x6A, 0xCD, 0xE3, 0xEB):
    _NO_MODRM[_op] = 1
for _op in (0xC2, 0xCA):
    _NO_MODRM[_op] = 2
for _op in (0xE8, 0xE9):
    _NO_MODRM[_op] = 4
_NO_MODRM[0x68] = "v"
for _op in range(0xB8, 0xC0):
    _NO_MODRM[_op] = "z"
for _op in range(0xA0, 0xA4):
    _NO_MODRM[_op] = "a"
del _op

# 32-bit only far CALL/JMP ptr16:32.
_NO_MODRM_X86 = {0x9A: 6, 0xEA: 6}

# Two-byte opcodes (0F xx) with no ModR/M.
_NO_MODRM_0F = {
    0x05: 0, 0x06: 0, 0x07: 0, 0x08: 0, 0x09: 0, 0x0B: 0,
    0x30: 0, 0x31: 0, 0xA2: 0,
}

# Immediate size for opcodes that DO have a ModR/M byte.
_IMM_MODRM = {
    0x80: 1, 0x82: 1, 0x83: 1, 0xC0: 1, 0xC1: 1, 0xC6: 1, 0x6B: 1,
    0x81: "v", 0xC7: "v", 0x69: "v",
}
_IMM_MODRM_0F = {0x70: 1, 0x71: 1, 0x72: 1, 0x73: 1, 0xBA: 1, 0xC2: 1}


@dataclass
class YargOptions:
    """Mirrors the yarg command-line flags. All modifiers are opt-in."""

    gp: bool = False            # wildcard GP register encoding (REX/ModR/M/SIB/+r)
    x86: bool = False           # 32-bit decoding
    keep_disp: bool = False     # do NOT wildcard displacements
    keep_imm: bool = False      # do NOT wildcard stack-relative immediates
    all_imm: bool = False       # wildcard every immediate
    strip: bool = True          # strip trailing ?? from the pattern
    offset_mode: int = 1        # 0 = full wildcard, 1 = keep last byte, 2 = keep last 2


@dataclass
class Instr:
    offset: int
    raw: bytes
    prefixes: bytes = b""
    rex: Optional[int] = None
    opcode: bytes = b""
    modrm: Optional[int] = None
    sib: Optional[int] = None
    disp: bytes = b""
    imm: bytes = b""
    verbatim: bool = False
    tokens: List[str] = field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.raw)


class _Truncated(Exception):
    """Byte stream ended mid-instruction."""


# ---------------------------------------------------------------------------
# Input parsing
# ---------------------------------------------------------------------------
def parse_hex(text: str) -> bytes:
    """Parse whatever shape of hex bytes got pasted in."""
    s = text.replace("{", " ").replace("}", " ").replace(",", " ")
    s = s.replace("\\x", " ").replace("0x", " ").replace("0X", " ")
    s = s.replace(":", " ").replace("-", " ")
    out = bytearray()
    for tok in s.split():
        if len(tok) % 2:
            raise ValueError(f"odd number of hex digits in '{tok}'")
        try:
            out.extend(bytes.fromhex(tok))
        except ValueError:
            raise ValueError(f"'{tok}' is not hex")
    return bytes(out)


# ---------------------------------------------------------------------------
# Instruction length decoder
# ---------------------------------------------------------------------------
def _resolve_size(spec, rex_w: bool, opsz16: bool, x86: bool) -> int:
    if spec == "v":
        return 2 if opsz16 else 4
    if spec == "z":
        if rex_w:
            return 8
        return 2 if opsz16 else 4
    if spec == "a":
        return 4 if x86 else 8
    return spec


def _no_modrm_imm(opcode: bytes, rex_w: bool, opsz16: bool, x86: bool):
    """Immediate size if the opcode has no ModR/M byte, else None."""
    if len(opcode) >= 2 and opcode[0] == 0x0F:
        b2 = opcode[1]
        if 0x80 <= b2 <= 0x8F:
            return 4
        return _NO_MODRM_0F.get(b2)
    b = opcode[0]
    if x86:
        if 0x40 <= b <= 0x4F:
            return 0
        if b in _NO_MODRM_X86:
            return _NO_MODRM_X86[b]
    spec = _NO_MODRM.get(b)
    if spec is None:
        return None
    return _resolve_size(spec, rex_w, opsz16, x86)


def _modrm_imm(opcode: bytes, reg: int, rex_w: bool, opsz16: bool, x86: bool) -> int:
    if len(opcode) >= 2 and opcode[0] == 0x0F:
        return _IMM_MODRM_0F.get(opcode[1], 0)
    b = opcode[0]
    if b == 0xF6:
        return 1 if reg == 0 else 0
    if b == 0xF7:
        return _resolve_size("v", rex_w, opsz16, x86) if reg == 0 else 0
    spec = _IMM_MODRM.get(b, 0)
    return _resolve_size(spec, rex_w, opsz16, x86)


def _take(data: bytes, i: int, n: int) -> int:
    if i + n > len(data):
        raise _Truncated
    return i + n


def _decode_one(data: bytes, i: int, x86: bool) -> Tuple[Instr, int]:
    start = i

    p0 = i
    while i < len(data) and data[i] in LEGACY_PREFIXES:
        i += 1
    prefixes = data[p0:i]
    opsz16 = 0x66 in prefixes

    rex = None
    if not x86 and i < len(data) and 0x40 <= data[i] <= 0x4F:
        rex = data[i]
        i += 1
    rex_w = rex is not None and bool(rex & 0x08)

    o0 = _take(data, i, 1) - 1
    i = o0 + 1
    if data[o0] == 0x0F:
        i = _take(data, i, 1)
        if data[i - 1] in (0x38, 0x3A):
            i = _take(data, i, 1)
    opcode = data[o0:i]

    modrm = sib = None
    disp = imm = b""

    imm_only = _no_modrm_imm(opcode, rex_w, opsz16, x86)
    if imm_only is not None:
        if imm_only:
            i = _take(data, i, imm_only)
            imm = data[i - imm_only : i]
    else:
        i = _take(data, i, 1)
        modrm = data[i - 1]
        mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7

        if mod != 3 and rm == 4:
            i = _take(data, i, 1)
            sib = data[i - 1]

        if mod == 1:
            disp_size = 1
        elif mod == 2:
            disp_size = 4
        elif mod == 0 and (rm == 5 or (sib is not None and (sib & 7) == 5)):
            disp_size = 4
        else:
            disp_size = 0
        if disp_size:
            i = _take(data, i, disp_size)
            disp = data[i - disp_size : i]

        imm_size = _modrm_imm(opcode, reg, rex_w, opsz16, x86)
        if imm_size:
            i = _take(data, i, imm_size)
            imm = data[i - imm_size : i]

    return (
        Instr(
            offset=start,
            raw=data[start:i],
            prefixes=prefixes,
            rex=rex,
            opcode=opcode,
            modrm=modrm,
            sib=sib,
            disp=disp,
            imm=imm,
        ),
        i,
    )


def decode(data: bytes, x86: bool = False) -> Tuple[List[Instr], List[str]]:
    """Walk the byte stream into instructions. Never raises."""
    instrs: List[Instr] = []
    warnings: List[str] = []
    i = 0

    while i < len(data):
        if data[i] in VEX_EVEX:
            warnings.append(
                f"offset {i}: VEX/EVEX prefix {data[i]:02X} not decoded - "
                f"remaining {len(data) - i} byte(s) emitted verbatim"
            )
            instrs.append(Instr(offset=i, raw=data[i:], verbatim=True))
            break
        try:
            instr, i = _decode_one(data, i, x86)
        except _Truncated:
            warnings.append(
                f"offset {i}: byte stream ends mid-instruction - "
                f"trailing {len(data) - i} byte(s) emitted verbatim"
            )
            instrs.append(Instr(offset=i, raw=data[i:], verbatim=True))
            break
        instrs.append(instr)

    return instrs, warnings


# ---------------------------------------------------------------------------
# Parameterization
# ---------------------------------------------------------------------------
def _fold(values) -> str:
    """Collapse a set of candidate byte values into one YARA hex token."""
    vals = sorted(set(values))
    if len(vals) == 1:
        return f"{vals[0]:02X}"

    groups = {}
    for v in vals:
        groups.setdefault(v >> 4, set()).add(v & 0xF)
    if all(len(lows) == 16 for lows in groups.values()):
        parts = [f"{h:X}?" for h in sorted(groups)]
        return parts[0] if len(parts) == 1 else "(" + "|".join(parts) + ")"
    if len(groups) == 1:
        # Deliberate over-approximation: surrounding bytes constrain the match.
        return f"{vals[0] >> 4:X}?"
    return "(" + "|".join(f"{v:02X}" for v in vals) + ")"


def _param_offset(raw: bytes, mode: int) -> List[str]:
    """parameterized_offset: 0 = all wild, 1 = keep last byte, 2 = keep last 2."""
    keep = max(0, min(mode, len(raw)))
    wild = len(raw) - keep
    return ["??"] * wild + [f"{b:02X}" for b in raw[wild:]]


def _is_stack_reg(field_val: int, ext_bit: int) -> bool:
    """RSP/RBP encode frame-relative access; r12/r13 are ordinary GP registers."""
    return ext_bit == 0 and field_val in (4, 5)


def _base_reg(mod: int, rm: int, sib: Optional[int], rex: Optional[int]):
    """(base register value, REX extension bit) for the memory operand, or (None, 0)."""
    rex_b = (rex & 0x01) if rex else 0
    rex_x = ((rex >> 1) & 0x01) if rex else 0
    if mod == 3:
        return rm, rex_b
    if rm == 4:
        base = sib & 7
        if base == 5 and mod == 0:
            return None, 0
        return base, rex_b
    if rm == 5 and mod == 0:
        return None, 0
    return rm, rex_b


def _uses_stack_reg(instr: Instr) -> bool:
    if instr.modrm is None:
        return False
    mod, reg, rm = instr.modrm >> 6, (instr.modrm >> 3) & 7, instr.modrm & 7
    rex_r = ((instr.rex >> 2) & 0x01) if instr.rex else 0
    if instr.opcode[0] not in REG_IS_EXTENSION and _is_stack_reg(reg, rex_r):
        return True
    base, ext = _base_reg(mod, rm, instr.sib, instr.rex)
    return base is not None and _is_stack_reg(base, ext)


def _modrm_token(instr: Instr, opts: YargOptions) -> str:
    modrm = instr.modrm
    if not opts.gp:
        return f"{modrm:02X}"

    mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
    rex_r = ((instr.rex >> 2) & 0x01) if instr.rex else 0
    rex_b = (instr.rex & 0x01) if instr.rex else 0

    wild_reg = instr.opcode[0] not in REG_IS_EXTENSION and not _is_stack_reg(reg, rex_r)
    if mod == 3:
        wild_rm = not _is_stack_reg(rm, rex_b)
    elif rm == 4 or (rm == 5 and mod == 0):
        wild_rm = False  # SIB indicator / RIP-relative, not a register
    else:
        wild_rm = not _is_stack_reg(rm, rex_b)

    if not wild_reg and not wild_rm:
        return f"{modrm:02X}"

    regs = range(8) if wild_reg else (reg,)
    rms = range(8) if wild_rm else (rm,)
    return _fold((mod << 6) | (r << 3) | m for r in regs for m in rms)


def _sib_token(instr: Instr, opts: YargOptions) -> str:
    sib = instr.sib
    if not opts.gp:
        return f"{sib:02X}"

    mod = instr.modrm >> 6
    scale, index, base = sib >> 6, (sib >> 3) & 7, sib & 7
    rex_x = ((instr.rex >> 1) & 0x01) if instr.rex else 0
    rex_b = (instr.rex & 0x01) if instr.rex else 0

    # index==4 with REX.X clear means "no index"; RBP index stays literal too
    wild_index = not _is_stack_reg(index, rex_x)
    wild_base = not (base == 5 and mod == 0) and not _is_stack_reg(base, rex_b)

    if not wild_index and not wild_base:
        return f"{sib:02X}"

    indexes = range(8) if wild_index else (index,)
    bases = range(8) if wild_base else (base,)
    return _fold((scale << 6) | (x << 3) | b for x in indexes for b in bases)


def _disp_tokens(instr: Instr, opts: YargOptions) -> List[str]:
    raw = instr.disp
    if not raw or opts.keep_disp:
        return [f"{b:02X}" for b in raw]

    mod, rm = instr.modrm >> 6, instr.modrm & 7
    if mod == 0 and rm == 5:
        # RIP-relative in x64, absolute address in x86 - both relocatable.
        return _param_offset(raw, opts.offset_mode)

    base, ext = _base_reg(mod, rm, instr.sib, instr.rex)
    if base is None:
        return _param_offset(raw, opts.offset_mode)
    if _is_stack_reg(base, ext):
        return ["??"] * len(raw)  # stack offsets vary with frame layout
    return [f"{b:02X}" for b in raw]  # structural offset (struct field access)


def _imm_tokens(instr: Instr, opts: YargOptions) -> List[str]:
    raw = instr.imm
    if not raw:
        return []
    if opts.all_imm:
        return ["??"] * len(raw)
    if not opts.keep_imm and _uses_stack_reg(instr):
        return ["??"] * len(raw)
    return [f"{b:02X}" for b in raw]


def parameterize(instr: Instr, opts: YargOptions) -> List[str]:
    """Turn one decoded instruction into YARA hex tokens."""
    if instr.verbatim:
        return [f"{b:02X}" for b in instr.raw]

    toks = [f"{b:02X}" for b in instr.prefixes]

    if instr.rex is not None:
        toks.append("4?" if opts.gp else f"{instr.rex:02X}")

    op = instr.opcode[0]
    two_byte = len(instr.opcode) >= 2 and op == 0x0F

    # Offset/address templates - always applied, offsets are relocatable.
    if two_byte and 0x80 <= instr.opcode[1] <= 0x8F:
        toks += [f"{b:02X}" for b in instr.opcode]
        return toks + _param_offset(instr.imm, opts.offset_mode)
    if not two_byte:
        if op in (0xE8, 0xE9):
            toks.append(f"{op:02X}")
            return toks + _param_offset(instr.imm, opts.offset_mode)
        if op == 0xEB or 0x70 <= op <= 0x7F:
            return toks + [f"{op:02X}", "??"]

        # Register-in-opcode templates - the register is only wildcarded with gp,
        # but the immediate is always parameterized.
        if 0x50 <= op <= 0x5F:
            return toks + ["5?" if opts.gp else f"{op:02X}"]
        if 0x91 <= op <= 0x97:
            return toks + ["9?" if opts.gp else f"{op:02X}"]
        if opts.x86 and 0x40 <= op <= 0x4F:
            return toks + ["4?" if opts.gp else f"{op:02X}"]
        if 0xB0 <= op <= 0xBF:
            toks.append("B?" if opts.gp else f"{op:02X}")
            return toks + ["??"] * len(instr.imm)

    toks += [f"{b:02X}" for b in instr.opcode]

    if instr.modrm is not None:
        toks.append(_modrm_token(instr, opts))
        if instr.sib is not None:
            toks.append(_sib_token(instr, opts))
        toks += _disp_tokens(instr, opts)

    return toks + _imm_tokens(instr, opts)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def generate_from_bytes(
    data: bytes, opts: YargOptions
) -> Tuple[str, List[Instr], List[str]]:
    """Parameterize a byte block. Returns (pattern, instructions, warnings)."""
    if not data:
        return "", [], []

    instrs, warnings = decode(data, x86=opts.x86)

    tokens: List[str] = []
    for instr in instrs:
        instr.tokens = parameterize(instr, opts)
        tokens += instr.tokens

    if opts.strip:
        while tokens and tokens[-1] == "??":
            tokens.pop()
        if not tokens:
            warnings.append("pattern is entirely wildcards - nothing left after strip")

    return " ".join(tokens), instrs, warnings


def generate(text: str, opts: YargOptions) -> Tuple[str, List[Instr], List[str]]:
    """
    Parameterize pasted instruction bytes.

    Returns (pattern, decoded instructions with .tokens filled in, warnings).
    Raises ValueError only when the input is not parseable as hex.
    """
    return generate_from_bytes(parse_hex(text), opts)


def generate_from_file(
    path: str,
    opts: YargOptions,
    offset: Optional[int] = None,
    rva: Optional[int] = None,
    size: int = 64,
) -> Tuple[str, List[Instr], List[str]]:
    """
    Parameterize `size` bytes read from a PE at a file offset or an RVA.

    Architecture comes from the PE header unless opts.x86 is already set.
    Raises ValueError for unusable input (missing/oversized range, unmapped RVA).
    """
    import pe_utils

    with open(path, "rb") as f:
        data = f.read()

    warnings: List[str] = []
    effective = opts

    try:
        pe = pe_utils.parse_pe(data)
        if not opts.x86 and not pe.is_64bit:
            effective = replace(opts, x86=True)
            warnings.append("PE machine is i386 - decoding as 32-bit")
    except pe_utils.PeError as exc:
        pe = None
        warnings.append(f"{exc} - reading at the raw file offset")

    if rva is not None:
        if pe is None:
            raise ValueError("rva was given but the file is not a readable PE")
        mapped = pe_utils.rva_to_offset(pe, rva)
        if mapped is None:
            raise ValueError(f"RVA 0x{rva:X} is not backed by file data in any section")
        start = mapped
    elif offset is not None:
        start = offset
    else:
        raise ValueError("either offset or rva must be given")

    if start < 0 or start >= len(data):
        raise ValueError(f"offset 0x{start:X} is outside the file ({len(data)} bytes)")
    if size <= 0:
        raise ValueError("size must be positive")

    block = data[start : start + size]
    if len(block) < size:
        warnings.append(
            f"only {len(block)} of {size} requested bytes available before end of file"
        )

    pattern, instrs, decode_warnings = generate_from_bytes(block, effective)
    return pattern, instrs, warnings + decode_warnings


# ---------------------------------------------------------------------------
# IDA MCP mode
# ---------------------------------------------------------------------------
IDA_MCP_URL = "http://127.0.0.1:13337/mcp"


class IdaUnavailable(Exception):
    """IDA MCP could not be reached or returned something unusable."""


def _ida_call(tool: str, arguments: dict, timeout: float = 20.0):
    """One JSON-RPC tools/call against IDA MCP. Returns the decoded text payload."""
    import json
    import urllib.error
    import urllib.request

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    ).encode()

    req = urllib.request.Request(
        IDA_MCP_URL,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        raise IdaUnavailable(
            f"IDA MCP not reachable on {IDA_MCP_URL} - is IDA open with the MCP plugin running? ({exc.reason})"
        )
    except OSError as exc:
        raise IdaUnavailable(f"IDA MCP request failed: {exc}")

    # Servers may answer as plain JSON or as an SSE "data:" stream.
    payload = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except ValueError:
            continue
    if payload is None:
        try:
            payload = json.loads(raw)
        except ValueError:
            raise IdaUnavailable(f"IDA MCP returned no JSON payload for {tool}")

    if "error" in payload:
        raise IdaUnavailable(f"IDA MCP error on {tool}: {payload['error']}")

    result = payload.get("result", payload)
    content = result.get("content") if isinstance(result, dict) else None
    if isinstance(content, list):
        texts = [c.get("text", "") for c in content if isinstance(c, dict)]
        joined = "\n".join(t for t in texts if t)
        try:
            return json.loads(joined)
        except ValueError:
            return joined
    return result


def _ida_first_list(value):
    """IDA MCP tools return either a list or a dict wrapping one; normalise."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("functions", "blocks", "regions", "results", "items", "data"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def _as_int(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16 if value.lower().startswith("0x") else 0)
        except ValueError:
            return None
    return None


def block_threshold(count: int) -> int:
    """~75% of blocks must match: tolerates a few compiler-inserted blocks."""
    half = count // 2 + 1
    return min(count, half + half // 2)


def is_weak_pattern(pattern: str) -> bool:
    """True for patterns too generic to be worth keeping in a rule."""
    tokens = pattern.split()
    if not tokens:
        return True
    if all("?" in t for t in tokens):
        return True
    # a lone call/jmp with a wildcarded offset matches almost anything
    if len(tokens) <= 5 and tokens[0] in ("E8", "E9"):
        return True
    return False


def generate_from_ida(target: str, opts: YargOptions):
    """
    Build one pattern per basic block of an IDA function.

    Returns (blocks, threshold, warnings) where blocks is a list of
    {"start": int, "pattern": str, "instrs": [Instr]} for the surviving blocks.
    Raises IdaUnavailable when IDA cannot be reached.
    """
    warnings: List[str] = []

    funcs = _ida_first_list(_ida_call("lookup_funcs", {"queries": target}))
    if not funcs:
        raise IdaUnavailable(f"IDA MCP found no function matching '{target}'")

    func = funcs[0]
    start_ea = None
    for key in ("start_ea", "start", "ea", "address", "addr"):
        start_ea = _as_int(func.get(key)) if isinstance(func, dict) else None
        if start_ea is not None:
            break
    if start_ea is None:
        raise IdaUnavailable(f"could not read a start address from lookup_funcs: {func}")

    raw_blocks = _ida_first_list(
        _ida_call("basic_blocks", {"addrs": f"0x{start_ea:X}"})
    )
    if not raw_blocks:
        raise IdaUnavailable(f"IDA MCP returned no basic blocks for 0x{start_ea:X}")

    blocks = []
    for rb in raw_blocks:
        if not isinstance(rb, dict):
            continue
        b_start = _as_int(rb.get("start") or rb.get("start_ea"))
        b_size = _as_int(rb.get("size"))
        b_end = _as_int(rb.get("end") or rb.get("end_ea"))
        if b_start is None:
            continue
        if b_size is None and b_end is not None:
            b_size = b_end - b_start
        if not b_size or b_size <= 0:
            continue
        blocks.append({"start": b_start, "size": b_size})

    if not blocks:
        raise IdaUnavailable("no usable basic blocks were returned")

    byte_result = _ida_call(
        "get_bytes",
        {"regions": [{"addr": f"0x{b['start']:X}", "size": b["size"]} for b in blocks]},
    )
    regions = _ida_first_list(byte_result)

    out = []
    for idx, blk in enumerate(blocks):
        hex_str = ""
        if idx < len(regions):
            region = regions[idx]
            if isinstance(region, dict):
                for key in ("bytes", "hex", "data", "value"):
                    if isinstance(region.get(key), str):
                        hex_str = region[key]
                        break
            elif isinstance(region, str):
                hex_str = region
        if not hex_str:
            warnings.append(f"block {idx} at 0x{blk['start']:X}: no bytes returned")
            continue

        try:
            data = parse_hex(hex_str)
        except ValueError as exc:
            warnings.append(f"block {idx} at 0x{blk['start']:X}: {exc}")
            continue

        if blk["size"] < 3:
            warnings.append(
                f"block {idx} at 0x{blk['start']:X}: only {blk['size']} bytes - skipped"
            )
            continue

        pattern, instrs, block_warnings = generate_from_bytes(data, opts)
        warnings.extend(
            f"block {idx} at 0x{blk['start']:X}: {w}" for w in block_warnings
        )

        if is_weak_pattern(pattern):
            warnings.append(
                f"block {idx} at 0x{blk['start']:X}: pattern too generic - dropped"
            )
            continue

        out.append({"start": blk["start"], "pattern": pattern, "instrs": instrs})

    if not out:
        raise IdaUnavailable(
            "every basic block was dropped as too small or too generic to match on"
        )

    return out, block_threshold(len(out)), warnings
