#!/usr/bin/env python3
"""
CAPE Monitor YARA Builder
A self-contained desktop GUI for designing and validating YARA rules
used by the CAPE Sandbox monitor (capemon / YaraHarness).
"""

import copy
import json
import os
import time
import warnings
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import pe_utils

try:
    # capstone's __init__ imports the deprecated pkg_resources, which emits a
    # UserWarning on newer setuptools; silence it only for this import.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        import capstone as _capstone
        from capstone import x86 as _cs_x86

    _CAPSTONE_OK = True
except Exception:
    _capstone = None
    _cs_x86 = None
    _CAPSTONE_OK = False

from yarg_engine import (
    IdaUnavailable,
    YargOptions,
    generate,
    generate_from_file,
    generate_from_ida,
)

# ---------------------------------------------------------------------------
# Theme Colors & Settings (Dark Cyber Theme)
# ---------------------------------------------------------------------------
BG_MAIN = "#080707"
BG_CARD = "#141212"
BG_INPUT = "#201b1b"
FG_PRIMARY = "#eaeaea"
FG_SECONDARY = "#aaaaaa"
ACCENT_RED = "#ff3333"
ACCENT_GREEN = "#f43f5e"
ACCENT_ORANGE = "#ff9f0a"
ACCENT_ERROR = "#ff3b30"
FONT_UI = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_CODE = ("Consolas", 10)

# Syntax colours for the byte-explorer disassembly listing.
DISASM_TAG_COLORS = {
    "verb": "#ffffff",       # mnemonic
    "reg": "#2dd4bf",        # registers (blue-green)
    "offset": ACCENT_RED,    # memory displacement / offset numbers
    "arg": ACCENT_ORANGE,    # immediate arguments
    "dest": "#ffd60a",       # call/jmp destinations (yellow)
    "neutral": FG_SECONDARY, # punctuation and size hints
}

# Registers list for action parameters
REGISTERS = [
    "rax",
    "eax",
    "rcx",
    "ecx",
    "rdx",
    "edx",
    "rbx",
    "ebx",
    "rsi",
    "esi",
    "rdi",
    "edi",
    "rsp",
    "esp",
    "rbp",
    "ebp",
    "rip",
    "eip",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
]

# Debugger Actions List
ACTIONS = [
    "",
    "scan",
    "dumpimage",
    "dump",
    "dumpsize",
    "setdump",
    "goto",
    "jmp",
    "ret",
    "wret",
    "skip",
    "nop",
    "call",
    "push",
    "pop",
    "stop",
    "exit",
    "sleep",
    "guard",
    "dumpstrings",
    "dumpstack",
    "step2oep",
    "hooks:1",
    "hooks:0",
    "hook-watch",
    "unwind",
    "print",
    "string",
    "clearzeroflag",
    "setzeroflag",
    "flipzeroflag",
    "clearsignflag",
    "setsignflag",
    "flipsignflag",
    "clearcarryflag",
    "setcarryflag",
    "flipcarryflag",
    "coverage",
    "SetEax",
    "SetEbx",
    "SetEcx",
    "SetEdx",
    "SetEsi",
    "SetEdi",
    "SetPtr",
    "SetSrc",
    "SetDst",
    "SetBp0",
    "SetBp1",
    "SetBp2",
    "SetBp3",
]

ACTION_KEYWORDS = ["src", "dst", "&src", "&dst"]

# A burst of keystrokes schedules one refresh instead of one per key.
UPDATE_DELAY_MS = 150

# Undo history depth. One entry per coalesced edit, not per keystroke.
HISTORY_LIMIT = 100

SESSION_VERSION = 1


def session_path():
    """Where the working session is autosaved between runs."""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "yaraman", "session.json")

# Debugger-relevant cape_options beyond the original set, grouped for the options
# panel. Value semantics taken from capemon's config.c: "bool" options are tested
# with value[0]=='1', so they are emitted as key=1; "entry" options pass through.
EXTRA_OPTION_GROUPS = [
    (
        "Tracing & Stepping",
        [
            ("entry", "stepmode", "Step Mode (stepmode):", "Single-step mode. Numeric."),
            (
                "entry",
                "trace-all",
                "Trace All (trace-all):",
                "Trace all threads rather than only the main thread. Numeric.",
            ),
            (
                "entry",
                "depth",
                "Trace Depth (depth):",
                "Call depth limit for tracing. Accepts a number or 'all'.",
            ),
            (
                "entry",
                "break-on-return",
                "Break on Return (break-on-return):",
                "Colon-separated list of APIs; breaks on each return address.",
            ),
            (
                "entry",
                "step-out",
                "Step Out (step-out):",
                "Address to step out to. Note: capemon writes this into bp0.",
            ),
            (
                "entry",
                "log-vexcept",
                "Log Vectored Exceptions (log-vexcept):",
                "Log vectored exception handler activity. Numeric.",
            ),
            (
                "entry",
                "no-logs",
                "No Logs (no-logs):",
                "Suppress behaviour logging. Numeric.",
            ),
            ("bool", "loopskip", "loopskip (Skip trace loops)", "Skip repeated loops during instruction tracing."),
            ("bool", "branch-trace", "branch-trace (Hardware branch trace)", "Enable branch tracing."),
            ("bool", "break-on-jit", "break-on-jit (Break on .NET JIT)", "Break on JIT-compiled .NET native code."),
            (
                "bool",
                "log-breakpoints",
                "log-breakpoints (Log bp hits)",
                "Log breakpoint hits to the behaviour log.",
            ),
        ],
    ),
    (
        "Dumping & Payload Capture",
        [
            (
                "entry",
                "unpacker",
                "Unpacker Mode (unpacker):",
                "Passive unpacking of payloads. Numeric.",
            ),
            ("entry", "procdump", "Process Dump (procdump):", "Enable process dumps. Numeric."),
            (
                "entry",
                "dump-on-api",
                "Dump on API (dump-on-api):",
                "Colon-separated APIs; dumps the calling module when one is used.",
            ),
            (
                "entry",
                "base-on-api",
                "Base on API (base-on-api):",
                "Colon-separated APIs; sets the breakpoint base address from them.",
            ),
            (
                "entry",
                "typestring",
                "Type String (typestring):",
                "Label recorded against dumped payloads. Single global instance.",
            ),
            ("bool", "injection", "injection (Capture injected payloads)", "Capture payloads injected between processes."),
            (
                "bool",
                "import-reconstruction",
                "import-reconstruction (Rebuild IAT)",
                "Reconstruct imports in process dumps.",
            ),
            ("bool", "dump-crypto", "dump-crypto (Dump crypto buffers)", "Dump buffers passed to crypto APIs."),
            (
                "bool",
                "base-on-alloc",
                "base-on-alloc (Base on exec alloc)",
                "Base breakpoints on executable memory allocations.",
            ),
            (
                "bool",
                "base-on-caller",
                "base-on-caller (Base on calling region)",
                "Base breakpoints on new calling regions.",
            ),
        ],
    ),
    (
        "In-Monitor Scanning & Hooks",
        [
            (
                "entry",
                "yara-timeout",
                "YARA Timeout (yara-timeout):",
                "Timeout for in-monitor YARA scans. 0 or less means unlimited.",
            ),
            ("bool", "yarascan", "yarascan (In-monitor YARA scans)", "Run YARA scans inside the monitor."),
            ("bool", "zerohook", "zerohook (Disable all hooks)", "Disable all hooks except the essential ones."),
        ],
    ),
]

EXTRA_BOOL_KEYS = [
    key for _, items in EXTRA_OPTION_GROUPS for kind, key, _, _ in items if kind == "bool"
]
EXTRA_ENTRY_KEYS = [
    key for _, items in EXTRA_OPTION_GROUPS for kind, key, _, _ in items if kind == "entry"
]

# capemon accepts these spellings for the same option
OPTION_ALIASES = {"log-bps": "log-breakpoints", "imprec": "import-reconstruction"}

# Slot-indexed options stored per breakpoint alongside 'hc'
BP_INDEXED_ENTRY_KEYS = ("count", "dumptype", "instr")


def default_global_options():
    opts = {
        "clear": False,
        "count": "0",
        "dump-limit": "10",
        "log-exceptions": False,
        "no-stealth": False,
        "force-sleepskip": False,
        "full-logs": False,
        "ntdll-protect": False,
        "hook-protect": False,
        "exclude-apis": "",
        "include-apis": "",
        "sysbpmode": "",
        "softbpmode": "",
        "dumpsize": "",
    }
    for key in EXTRA_BOOL_KEYS:
        opts[key] = False
    for key in EXTRA_ENTRY_KEYS:
        opts[key] = ""
    return opts


def default_breakpoints():
    return [
        {
            "enabled": False,
            "bp_type": "bp",
            "target": "",
            "offset_type": "start",
            "offset": "0",
            "action": "",
            "action_param": "",
            "hc": "1",
            "bpva": False,
            "count": "",
            "dumptype": "",
            "instr": "",
        }
        for _ in range(4)
    ]


# Keys that move the cursor without editing - allowed in the read-only preview
PREVIEW_NAV_KEYS = {
    "Left",
    "Right",
    "Up",
    "Down",
    "Home",
    "End",
    "Prior",
    "Next",
    "Shift_L",
    "Shift_R",
    "Control_L",
    "Control_R",
    "Alt_L",
    "Alt_R",
}

DUMPIMAGE_OPTIONS = ["", "0x400000", "kernel32:VirtualAlloc", "caller", "base"] + REGISTERS + ACTION_KEYWORDS

# Actions requiring parameter configurations
ACTIONS_WITH_PARAM = {
    "dump": ("Register/Pattern/Size:", REGISTERS, "normal"),
    "dumpimage": (
        "Target Address/Register/Keyword/API Pointer (Optional):",
        DUMPIMAGE_OPTIONS,
        "normal",
    ),
    "dumpsize": ("Register/Size:", REGISTERS, "normal"),
    "setdump": ("Register/Size:", REGISTERS, "normal"),
    "goto": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "jmp": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "wret": ("Value/Register:", REGISTERS, "normal"),
    "call": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "push": ("Value/Register:", REGISTERS, "normal"),
    "sleep": ("Duration (ms):", ["1000", "5000"], "normal"),
    "print": ("Register/Address:", REGISTERS, "normal"),
    "string": ("Register/Address:", REGISTERS, "normal"),
    "unwind": ("Frame Count/Address:", [], "normal"),
    "SetEax": ("Value/Register:", REGISTERS, "normal"),
    "SetEbx": ("Value/Register:", REGISTERS, "normal"),
    "SetEcx": ("Value/Register:", REGISTERS, "normal"),
    "SetEdx": ("Value/Register:", REGISTERS, "normal"),
    "SetEsi": ("Value/Register:", REGISTERS, "normal"),
    "SetEdi": ("Value/Register:", REGISTERS, "normal"),
    "SetPtr": ("Ptr Value/Register:", REGISTERS, "normal"),
    "SetSrc": ("Src Value/Register:", REGISTERS, "normal"),
    "SetDst": ("Dst Value/Register:", REGISTERS, "normal"),
    "SetBp0": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "SetBp1": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "SetBp2": ("Address/Symbol:", ["ep", "zero"], "normal"),
    "SetBp3": ("Address/Symbol:", ["ep", "zero"], "normal"),
}


# ---------------------------------------------------------------------------
# Helper classes
# ---------------------------------------------------------------------------
class ToolTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip_window = None
        widget.bind("<Enter>", self.show_tip)
        widget.bind("<Leave>", self.hide_tip)

    def show_tip(self, event=None):
        if self.tip_window or not self.text:
            return
        x, y, cx, cy = self.widget.bbox("insert")
        x = x + self.widget.winfo_rootx() + 27
        y = y + self.widget.winfo_rooty() + 27
        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(1)
        tw.wm_geometry(f"+{x}+{y}")
        label = tk.Label(
            tw,
            text=self.text,
            justify=tk.LEFT,
            background="#ffffe0",
            foreground="#000000",
            relief=tk.SOLID,
            borderwidth=1,
            font=("tahoma", "8", "normal"),
        )
        label.pack(ipadx=1)

    def hide_tip(self, event=None):
        tw = self.tip_window
        self.tip_window = None
        if tw:
            tw.destroy()


# ---------------------------------------------------------------------------
# YARA Hex String Parser Logic
# ---------------------------------------------------------------------------
def parse_yara_hex(hex_str: str):
    """
    Parses a YARA hex pattern like { 4? 8D 05 [4] 4? 8D 0D }
    Returns: (list of tokens, total_length)
    """
    import re

    s = hex_str.strip()
    if s.startswith("{"):
        s = s[1:]
    if s.endswith("}"):
        s = s[:-1]
    s = s.strip()

    # YARA allows whitespace inside jumps, e.g. "[ 200 - 300 ]"; collapse it so
    # the token survives the whitespace split below as a single "[200-300]".
    s = re.sub(r"\[[^\]]*\]", lambda m: re.sub(r"\s+", "", m.group(0)), s)

    raw_tokens = [t for t in s.split() if t.strip()]
    tokens = []
    current_offset = 0

    for rt in raw_tokens:
        size = 1
        is_wildcard = False
        # A range jump like [3-5] is genuinely variable-length; a fixed [3] is
        # exactly N unknown bytes and can be disassembled inline as wildcards.
        variable = False

        if rt.startswith("[") and rt.endswith("]"):
            val = rt[1:-1]
            is_wildcard = True
            if "-" in val:
                variable = True
                try:
                    _, high = map(int, val.split("-"))
                    size = high
                except ValueError:
                    size = 1
            else:
                try:
                    size = int(val)
                except ValueError:
                    size = 1
        elif rt.startswith("(") and rt.endswith(")"):
            # Alternative set like (44|4C|54|5C) - one byte, several candidates
            is_wildcard = True
            size = 1
        elif "?" in rt or "??" in rt:
            is_wildcard = True
            size = 1
        else:
            clean = rt.replace(" ", "")
            size = max(1, len(clean) // 2)

        tokens.append(
            {
                "label": rt,
                "size": size,
                "start_offset": current_offset,
                "end_offset": current_offset + size - 1,
                "is_wildcard": is_wildcard,
                "variable": variable,
            }
        )
        current_offset += size

    return tokens, current_offset


def _token_fill_bytes(tok):
    """Best-effort concrete bytes for a token, used only to feed the disassembler.

    Wildcard nibbles keep the known half; unknown nibbles/alternatives become 0
    (or the first alternative). Gap bytes ([N] / [m-n]) return zero-fill.
    """
    rt = tok["label"]
    size = tok["size"]
    if tok["is_wildcard"]:
        if rt.startswith("(") and rt.endswith(")"):
            first = rt[1:-1].split("|")[0].strip()
            try:
                return bytes([int(first, 16)])
            except ValueError:
                return b"\x00"
        if rt.startswith("["):
            return b"\x00" * size
        hi, lo = (rt + "?")[0], (rt + "?")[1]
        val = 0
        if hi != "?":
            val |= int(hi, 16) << 4
        if lo != "?":
            val |= int(lo, 16)
        return bytes([val])
    clean = rt.replace(" ", "")
    try:
        return bytes.fromhex(clean)
    except ValueError:
        return b"\x00" * size


def _build_disasm_buffer(tokens, total_len, match_bytes):
    if match_bytes is not None:
        return bytes(match_bytes[:total_len])
    buf = bytearray(total_len)
    for tok in tokens:
        fill = _token_fill_bytes(tok)
        start = tok["start_offset"]
        for i in range(tok["size"]):
            buf[start + i] = fill[i] if i < len(fill) else 0
    return bytes(buf)


def _mask_mem_disp(piece):
    """Replace the displacement inside a single memory operand with '??'."""
    import re

    if re.search(r"[+-] 0x[0-9a-f]+", piece):
        return re.sub(r"[+-] 0x[0-9a-f]+", "+ ??", piece)
    if re.search(r"\[0x[0-9a-f]+\]", piece):
        return re.sub(r"0x[0-9a-f]+", "??", piece)
    # Displacement was zero (not printed) - inject a placeholder before the ']'.
    return piece.replace("]", " + ??]", 1) if "]" in piece else piece


def _mask_op_str(insn, wildcard_set):
    """Replace wildcarded immediate/displacement operands with '??'.

    Filler bytes make wildcarded operands decode to arbitrary values, so mask
    them by operand structure rather than trusting the printed literal.
    """
    op_str = insn.op_str
    enc = insn.encoding
    addr = insn.address

    def range_wild(off, sz):
        return sz > 0 and any((addr + off + k) in wildcard_set for k in range(sz))

    imm_wild = range_wild(enc.imm_offset, enc.imm_size)
    disp_wild = range_wild(enc.disp_offset, enc.disp_size)
    if not imm_wild and not disp_wild:
        return op_str

    pieces = op_str.split(", ") if op_str else []
    ops = insn.operands
    if len(pieces) != len(ops):
        return op_str  # implicit operands - leave untouched rather than corrupt

    for i, op in enumerate(ops):
        if op.type == _cs_x86.X86_OP_IMM and imm_wild:
            pieces[i] = "??"
        elif op.type == _cs_x86.X86_OP_MEM and disp_wild:
            pieces[i] = _mask_mem_disp(pieces[i])
    return ", ".join(pieces)


# Size directives / hints in op_str that are not registers.
_DISASM_KEYWORDS = {
    "ptr", "byte", "word", "dword", "qword", "tbyte", "fword",
    "xmmword", "ymmword", "zmmword", "short", "near", "far",
}


def _colorize_disasm(mnemonic, op_str):
    """Split an instruction into (text, tag) segments for coloured rendering.

    Tags: verb, reg, offset (memory displacement), arg (immediate), dest
    (branch target), neutral (punctuation / size hints).
    """
    import re

    segments = [(mnemonic, "verb")]
    if not op_str:
        return segments
    segments.append((" ", "neutral"))

    branch = mnemonic == "call" or mnemonic.startswith("j") or mnemonic.startswith("loop")
    depth = 0
    token_re = re.compile(r"0x[0-9a-fA-F]+|\?\?|[A-Za-z_][A-Za-z0-9_]*|\d+|.")

    for tok in token_re.findall(op_str):
        if tok == "[":
            depth += 1
            segments.append((tok, "neutral"))
        elif tok == "]":
            depth = max(0, depth - 1)
            segments.append((tok, "neutral"))
        elif tok == "??" or tok.startswith("0x") or tok.isdigit():
            if depth > 0:
                tag = "offset"
            elif branch:
                tag = "dest"
            else:
                tag = "arg"
            segments.append((tok, tag))
        elif tok[0].isalpha() or tok[0] == "_":
            segments.append((tok, "neutral" if tok.lower() in _DISASM_KEYWORDS else "reg"))
        else:
            segments.append((tok, "neutral"))
    return segments


def _fmt_end_gutter(addr, total_len):
    """End-relative address (offset from match end) as shown in the gutter."""
    d = addr - total_len + 1
    return f"*+{d}" if d >= 0 else f"*{d}"


def disassemble_pattern(tokens, total_len, match_bytes, x64):
    """Turn parsed hex tokens into explorer rows.

    Returns a list of rows, each: {kind, gutter, scheme, offsets, segments}.
    - kind: 'insn', 'db' (undecodable bytes) or 'gap' (variable [m-n] jump).
    - gutter: the address label ('' for gaps).
    - scheme: 'start' before any variable gap, 'end' after one, None for gaps -
      the stable coordinate for binding a byte's offset (see on_byte_click).
    - segments: list of (text, tag) pairs for coloured rendering.
    A variable [m-n] gap makes every following byte's absolute offset unknown,
    so those rows switch to end-relative addressing (offset from the match end),
    which is invariant to the gap length.
    Returns None if capstone is unavailable.
    """
    if not _CAPSTONE_OK:
        return None

    wildcard_set = set()
    for tok in tokens:
        if tok["is_wildcard"]:
            wildcard_set.update(
                range(tok["start_offset"], tok["start_offset"] + tok["size"])
            )
    buf = _build_disasm_buffer(tokens, total_len, match_bytes)

    # Segment the buffer, breaking only at variable-length ([m-n]) gaps whose
    # byte count is unknown. Fixed [N] gaps are exactly N wildcard bytes and stay
    # inline so instructions spanning them (e.g. E8 [3] 00 -> call ??) decode.
    segments = []  # (start, end, is_gap, gap_label)
    if match_bytes is not None:
        segments.append((0, total_len, False, None))
    else:
        run_start = None
        for tok in tokens:
            if tok.get("variable"):
                if run_start is not None:
                    segments.append((run_start, tok["start_offset"], False, None))
                    run_start = None
                segments.append(
                    (
                        tok["start_offset"],
                        tok["start_offset"] + tok["size"],
                        True,
                        tok["label"],
                    )
                )
            elif run_start is None:
                run_start = tok["start_offset"]
        if run_start is not None:
            segments.append((run_start, total_len, False, None))

    mode = _capstone.CS_MODE_64 if x64 else _capstone.CS_MODE_32
    md = _capstone.Cs(_capstone.CS_ARCH_X86, mode)
    md.detail = True

    def gutter_for(addr, post_gap):
        return _fmt_end_gutter(addr, total_len) if post_gap else f"{addr:04X}"

    rows = []
    post_gap = False
    for start, end, is_gap, gap_label in segments:
        if is_gap:
            rows.append(
                {
                    "kind": "gap",
                    "gutter": "",
                    "scheme": None,
                    "offsets": [],
                    "segments": [(f"{gap_label}  variable gap", "neutral")],
                }
            )
            post_gap = True
            continue

        scheme = "end" if post_gap else "start"
        consumed = start
        for insn in md.disasm(buf[start:end], start):
            offs = list(range(insn.address, insn.address + insn.size))
            rows.append(
                {
                    "kind": "insn",
                    "gutter": gutter_for(insn.address, post_gap),
                    "scheme": scheme,
                    "offsets": offs,
                    "segments": _colorize_disasm(
                        insn.mnemonic, _mask_op_str(insn, wildcard_set)
                    ),
                }
            )
            consumed = insn.address + insn.size

        if consumed < end:
            rows.append(
                {
                    "kind": "db",
                    "gutter": gutter_for(consumed, post_gap),
                    "scheme": scheme,
                    "offsets": list(range(consumed, end)),
                    "segments": [("db (undecodable)", "neutral")],
                }
            )

    return rows


# ---------------------------------------------------------------------------
# YARA Rules Importer / Parser Logic
# ---------------------------------------------------------------------------
def strip_comments(text: str) -> str:
    """Strip // and /* */ comments, leaving anything inside "..." untouched."""
    out = []
    i = 0
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def parse_bp_target_value(val: str):
    import re

    if "*" in val:
        target, rest = val.split("*", 1)
        offset_type = "end"
        if rest.startswith("+"):
            offset = rest[1:]
        elif rest.startswith("-"):
            offset = rest
        else:
            offset = rest
        return target.strip(), offset_type, offset.strip()
    else:
        m = re.match(r"^([^\+\-]+)([\+\-].*)$", val)
        if m:
            target = m.group(1)
            offset = m.group(2)
            offset_type = "start"
            if offset.startswith("+"):
                offset = offset[1:]
            return target.strip(), offset_type, offset.strip()
        else:
            return val.strip(), "start", "0"


def parse_cape_options(opts_str: str, rule: dict):
    import re

    parts = [p.strip() for p in opts_str.split(",") if p.strip()]

    rule["global_options"] = default_global_options()
    rule["breakpoints"] = default_breakpoints()
    # sysbp=/bp= are unbounded colon-lists but only 4 slots exist; anything that
    # does not fit is recorded here so run_validation can report the loss.
    rule["dropped_breakpoints"] = []

    sysbp_raw_list = []
    softbp_raw_list = []
    softbp_action_raw_list = []

    for part in parts:
        if "=" in part:
            key, val = part.split("=", 1)
            key = key.strip()
            val = val.strip()
            key = OPTION_ALIASES.get(key, key)

            if key == "count":
                rule["global_options"]["count"] = val
            elif key == "dump-limit":
                rule["global_options"]["dump-limit"] = val
            elif key == "log-exceptions":
                rule["global_options"]["log-exceptions"] = val == "1"
            elif key == "no-stealth":
                rule["global_options"]["no-stealth"] = val == "1"
            elif key == "force-sleepskip":
                rule["global_options"]["force-sleepskip"] = val == "1"
            elif key == "full-logs":
                rule["global_options"]["full-logs"] = val == "1"
            elif key == "ntdll-protect":
                rule["global_options"]["ntdll-protect"] = val == "1"
            elif key == "hook-protect":
                rule["global_options"]["hook-protect"] = val == "1"
            elif key == "exclude-apis":
                rule["global_options"]["exclude-apis"] = val
            elif key == "include-apis":
                rule["global_options"]["include-apis"] = val
            elif key == "sysbpmode":
                rule["global_options"]["sysbpmode"] = val
            elif key == "softbpmode":
                rule["global_options"]["softbpmode"] = val
            elif key == "dumpsize":
                rule["global_options"]["dumpsize"] = val
            elif key == "sysbp":
                sysbp_raw_list = [t.strip() for t in val.split(":") if t.strip()]
            elif key == "bp":
                softbp_raw_list = [t.strip() for t in val.split(":") if t.strip()]
            elif key == "action":
                softbp_action_raw_list = [
                    t.strip() for t in val.split("|") if t.strip()
                ]
            elif key in EXTRA_BOOL_KEYS:
                rule["global_options"][key] = val == "1"
            elif key in EXTRA_ENTRY_KEYS:
                rule["global_options"][key] = val
            else:
                m = re.match(
                    r"^(bp|br|action|hc|bpva|count|dumptype|instruction|instr)(\d)$",
                    key,
                )
                if m:
                    prefix = m.group(1)
                    idx = int(m.group(2))
                    if 0 <= idx < 4:
                        bp = rule["breakpoints"][idx]
                        if prefix in ("bp", "br"):
                            bp["enabled"] = True
                            bp["bp_type"] = prefix
                            target, off_type, offset = parse_bp_target_value(val)
                            bp["target"] = target
                            bp["offset_type"] = off_type
                            bp["offset"] = offset
                        elif prefix == "action":
                            if ":" in val:
                                act, param = val.split(":", 1)
                                bp["action"] = act
                                bp["action_param"] = param
                            else:
                                bp["action"] = val
                                bp["action_param"] = ""
                        elif prefix == "hc":
                            bp["hc"] = val
                        elif prefix == "bpva":
                            bp["bpva"] = val == "1"
                        elif prefix == "instruction":
                            bp["instr"] = val
                        else:
                            bp[prefix] = val
        else:
            flag = part.strip()
            flag = OPTION_ALIASES.get(flag, flag)
            if flag in EXTRA_BOOL_KEYS:
                rule["global_options"][flag] = True
            elif flag == "clear":
                rule["global_options"]["clear"] = True
            elif flag == "log-exceptions":
                rule["global_options"]["log-exceptions"] = True
            elif flag == "no-stealth":
                rule["global_options"]["no-stealth"] = True
            elif flag == "force-sleepskip":
                rule["global_options"]["force-sleepskip"] = True
            elif flag == "full-logs":
                rule["global_options"]["full-logs"] = True
            elif flag == "ntdll-protect":
                rule["global_options"]["ntdll-protect"] = True
            elif flag == "hook-protect":
                rule["global_options"]["hook-protect"] = True

    for sysbp_val in sysbp_raw_list:
        target, off_type, offset = parse_bp_target_value(sysbp_val)
        assigned = False
        for bp in rule["breakpoints"]:
            if not bp["enabled"]:
                bp["enabled"] = True
                bp["bp_type"] = "sysbp"
                bp["target"] = target
                bp["offset_type"] = off_type
                bp["offset"] = offset
                assigned = True
                break
        if not assigned:
            rule["dropped_breakpoints"].append(f"sysbp={sysbp_val}")

    for i, softbp_val in enumerate(softbp_raw_list):
        target, off_type, offset = parse_bp_target_value(softbp_val)

        action_val = ""
        action_param = ""
        if i < len(softbp_action_raw_list):
            raw_action = softbp_action_raw_list[i]
            if ":" in raw_action:
                action_val, action_param = raw_action.split(":", 1)
            else:
                action_val = raw_action

        assigned = False
        for bp in rule["breakpoints"]:
            if not bp["enabled"]:
                bp["enabled"] = True
                bp["bp_type"] = "softbp"
                bp["target"] = target
                bp["offset_type"] = off_type
                bp["offset"] = offset
                if action_val:
                    bp["action"] = action_val
                    bp["action_param"] = action_param
                assigned = True
                break
        if not assigned:
            entry = f"bp={softbp_val}"
            if action_val:
                entry += f" (action={action_val}{':' + action_param if action_param else ''})"
            rule["dropped_breakpoints"].append(entry)


def import_yara_file(file_content: str):
    import re

    file_content = strip_comments(file_content)

    rules = []
    current_rule = None

    lines = file_content.splitlines()
    state = "OUTSIDE"

    rule_header_pat = re.compile(r"^\s*(?:private\s+|global\s+)?rule\s+(\w+)")

    accumulating_hex_name = None
    accumulating_hex_val = []

    for line_raw in lines:
        line = line_raw.strip()
        if not line:
            continue

        # If we are accumulating a multi-line hex pattern, process it first
        if accumulating_hex_name:
            accumulating_hex_val.append(line)
            if "}" in line:
                # Finished accumulating this hex pattern
                full_val = " ".join(accumulating_hex_val)
                # Clean up whitespace
                full_val = re.sub(r"\s+", " ", full_val)
                if current_rule is not None:
                    current_rule["strings"].append(
                        (
                            accumulating_hex_name,
                            full_val,
                            True,
                            False,
                            False,
                            False,
                            False,
                            False,
                            False,
                            False,
                            False,
                        )
                    )
                accumulating_hex_name = None
                accumulating_hex_val = []
            continue

        m_header = rule_header_pat.match(line)
        if m_header:
            rule_name = m_header.group(1)
            current_rule = {
                "name": rule_name,
                "author": "",
                "description": "",
                "hash": "",
                "strings": [],
                "condition": [],
                "global_options": default_global_options(),
                "breakpoints": default_breakpoints(),
                "dropped_breakpoints": [],
            }
            rules.append(current_rule)
            state = "INSIDE"
            continue

        if not current_rule:
            continue

        if re.match(r"^meta\s*:$", line):
            state = "META"
            continue
        elif re.match(r"^strings\s*:$", line):
            state = "STRINGS"
            continue
        elif re.match(r"^condition\s*:$", line):
            state = "CONDITION"
            continue
        elif line == "}":
            state = "OUTSIDE"
            current_rule = None
            continue

        if state == "META":
            m_meta = re.match(r"^(\w+)\s*=\s*(.*)$", line)
            if m_meta:
                key = m_meta.group(1)
                val = m_meta.group(2)
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1]

                if key == "author":
                    current_rule["author"] = val
                elif key == "description":
                    current_rule["description"] = val
                elif key == "hash":
                    current_rule["hash"] = val
                elif key == "cape_options":
                    parse_cape_options(val, current_rule)

        elif state == "STRINGS":
            m_str = re.match(r"^(\$[a-zA-Z0-9_]*)\s*=\s*(.*)$", line)
            if m_str:
                str_name = m_str.group(1)
                str_rest = m_str.group(2).strip()

                if str_rest.startswith("{"):
                    if "}" in str_rest:
                        # Single-line hex pattern
                        current_rule["strings"].append(
                            (
                                str_name,
                                str_rest,
                                True,
                                False,
                                False,
                                False,
                                False,
                                False,
                                False,
                                False,
                                False,
                            )
                        )
                    else:
                        # Multi-line hex pattern starts
                        accumulating_hex_name = str_name
                        accumulating_hex_val = [str_rest]
                else:
                    is_bytes = False
                    if str_rest.startswith('"'):
                        str_val_m = re.match(r'^"((?:[^"\\]|\\.)*)"\s*(.*)$', str_rest)
                        if str_val_m:
                            val = str_val_m.group(1)
                            modifiers_str = str_val_m.group(2)
                            mods = modifiers_str.strip().split()
                            ascii_val = "ascii" in mods
                            wide_val = "wide" in mods
                            nocase_val = "nocase" in mods
                            fullword_val = "fullword" in mods
                            private_val = "private" in mods
                            xor_val = "xor" in mods or any(
                                m.startswith("xor(") for m in mods
                            )
                            base64_val = "base64" in mods or any(
                                m.startswith("base64(") for m in mods
                            )
                            base64wide_val = "base64wide" in mods or any(
                                m.startswith("base64wide(") for m in mods
                            )
                        else:
                            val = str_rest
                            ascii_val = False
                            wide_val = False
                            nocase_val = False
                            fullword_val = False
                            private_val = False
                            xor_val = False
                            base64_val = False
                            base64wide_val = False
                    else:
                        val = str_rest
                        ascii_val = False
                        wide_val = False
                        nocase_val = False
                        fullword_val = False
                        private_val = False
                        xor_val = False
                        base64_val = False
                        base64wide_val = False

                    current_rule["strings"].append(
                        (
                            str_name,
                            val,
                            is_bytes,
                            ascii_val,
                            wide_val,
                            nocase_val,
                            fullword_val,
                            private_val,
                            xor_val,
                            base64_val,
                            base64wide_val,
                        )
                    )
        elif state == "CONDITION":
            if "}" in line:
                idx = line.rfind("}")
                line_val = line[:idx].strip()
                if line_val:
                    current_rule["condition"].append(line_val)
                state = "OUTSIDE"
                current_rule = None
            else:
                current_rule["condition"].append(line)

    for r in rules:
        if isinstance(r.get("condition"), list):
            r["condition"] = "\n".join(r["condition"]).strip()
        if not r.get("condition"):
            r["condition"] = "all of them"

    return rules


# ---------------------------------------------------------------------------
# Main App Class
# ---------------------------------------------------------------------------
class CapeYaraBuilderApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CAPE Sandbox Monitor YARA Builder")
        self.geometry("1350x850")
        self.configure(bg=BG_MAIN)

        # Rules List State (Starts completely blank/empty strings & metadata)
        self.rules = []
        self.selected_rule_idx = 0

        # Grid interaction state
        self.parsed_tokens = []
        self.parsed_total_len = 0

        # Bytes each pattern actually matched during the last sample scan,
        # keyed by string name: {"$pat_1": [(file_offset, matched_bytes), ...]}
        self.match_data = {}

        # Pending debounced refresh, and the last document we handed to yara
        self._update_job = None
        self._last_validated_source = None
        self._last_compile_warnings = []

        # Byte Explorer widgets are reused across refreshes.
        self._explorer_rows = []
        self._explorer_message = None
        self.explorer_x64 = tk.BooleanVar(value=True)
        # Per-offset stable coordinate ('start'/'end') around variable gaps.
        self._explorer_schemes = {}

        # Undo/redo stacks of full-state snapshots. Must exist before build_ui,
        # since building the first rule already triggers a refresh.
        self._undo_stack = []
        self._redo_stack = []
        self._suspend_history = True
        self._last_history_key = None

        # One-shot banner shown in the validation console until the first edit
        self._session_notice = None

        # Configure styles
        self.setup_styles()

        # Build UI layout
        self.build_ui()

        # Add initial blank rule, then let the autosaved session replace it
        self.add_new_rule(initial=True)
        restored = self.load_session()

        # Baseline snapshot: whatever we start from is the state undo returns to
        self._suspend_history = False
        self._undo_stack = [self.snapshot_state()]
        self._redo_stack = []
        self.update_history_buttons()

        if restored:
            # Sticky until the first real edit - any refresh rewrites the console
            self._session_notice = (
                f"[*] Restored autosaved session from {restored} "
                f"({len(self.rules)} rule(s)). Use 'Discard Session' to start clean."
            )
            self.run_validation()

        self.bind("<Control-z>", self.undo)
        self.bind("<Control-y>", self.redo)
        self.bind("<Control-Shift-Z>", self.redo)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Bind mouse wheel recursively
        self.bind_mouse_wheel()

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(".", background=BG_MAIN, foreground=FG_PRIMARY, font=FONT_UI)
        style.configure("TLabel", background=BG_MAIN, foreground=FG_PRIMARY)
        style.configure("TFrame", background=BG_MAIN)

        style.configure(
            "TLabelframe",
            background=BG_MAIN,
            bordercolor=BG_CARD,
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label",
            background=BG_MAIN,
            foreground=ACCENT_RED,
            font=FONT_BOLD,
        )

        style.configure(
            "TButton",
            background=BG_CARD,
            foreground=FG_PRIMARY,
            borderwidth=1,
            relief="flat",
            padding=6,
        )
        style.map(
            "TButton",
            background=[("active", ACCENT_RED), ("pressed", BG_INPUT)],
            foreground=[("active", BG_MAIN)],
        )

        style.configure(
            "Accent.TButton", background=ACCENT_RED, foreground=BG_MAIN, font=FONT_BOLD
        )
        style.map("Accent.TButton", background=[("active", "#cc0000")])

        style.configure("TCheckbutton", background=BG_MAIN, foreground=FG_PRIMARY)
        style.map(
            "TCheckbutton",
            background=[("active", BG_MAIN)],
            foreground=[("active", ACCENT_RED)],
        )

        # Combobox High-Contrast Theming
        style.configure(
            "TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_CARD,
            foreground=FG_PRIMARY,
            arrowcolor=FG_PRIMARY,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", BG_INPUT), ("disabled", BG_MAIN)],
            background=[("readonly", BG_CARD), ("disabled", BG_MAIN)],
            foreground=[("readonly", FG_PRIMARY), ("disabled", FG_SECONDARY)],
            arrowcolor=[("disabled", FG_SECONDARY)],
        )

        # Notebook High-Contrast Theming
        style.configure("TNotebook", background=BG_MAIN, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=BG_CARD,
            foreground=FG_SECONDARY,
            padding=[10, 4],
            borderwidth=1,
            relief="solid",
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_INPUT), ("active", BG_CARD)],
            foreground=[("selected", ACCENT_RED), ("active", FG_PRIMARY)],
        )

        # Option Database dropdown styling for ttk Comboboxes
        self.option_add("*TCombobox*Listbox.background", BG_INPUT)
        self.option_add("*TCombobox*Listbox.foreground", FG_PRIMARY)
        self.option_add("*TCombobox*Listbox.selectBackground", ACCENT_RED)
        self.option_add("*TCombobox*Listbox.selectForeground", BG_MAIN)
        self.option_add("*TCombobox*Listbox.font", FONT_UI)

    def on_main_mouse_wheel(self, event):
        # Scroll main canvas
        self.main_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def bind_mouse_wheel(self):
        """Walk the tree once at start-up. Widgets created later (byte cells) bind
        on_main_mouse_wheel themselves rather than triggering another full walk."""

        def bind_widget(widget):
            # Skip scroll hijacking on text/listboxes
            if isinstance(widget, (tk.Text, tk.Listbox)):
                return
            widget.bind("<MouseWheel>", self.on_main_mouse_wheel)
            for child in widget.winfo_children():
                bind_widget(child)

        bind_widget(self.main_scroll_frame)
        self.main_canvas.bind("<MouseWheel>", self.on_main_mouse_wheel)

    def build_ui(self):
        # Main scrollable canvas container
        container = ttk.Frame(self)
        container.pack(fill=tk.BOTH, expand=True)

        self.main_canvas = tk.Canvas(container, bg=BG_MAIN, highlightthickness=0)
        self.main_scrollbar = ttk.Scrollbar(
            container, orient="vertical", command=self.main_canvas.yview
        )
        self.main_scroll_frame = ttk.Frame(self.main_canvas)

        self.main_canvas_window = self.main_canvas.create_window(
            (0, 0), window=self.main_scroll_frame, anchor="nw"
        )

        self.main_scroll_frame.bind(
            "<Configure>",
            lambda e: self.main_canvas.configure(
                scrollregion=self.main_canvas.bbox("all")
            ),
        )
        self.main_canvas.bind(
            "<Configure>",
            lambda e: self.main_canvas.itemconfig(
                self.main_canvas_window, width=e.width
            ),
        )
        self.main_canvas.configure(yscrollcommand=self.main_scrollbar.set)

        self.main_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.main_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Rules Manager Frame at top of scrollable frame
        top_frame = ttk.Frame(self.main_scroll_frame, padding=10)
        top_frame.pack(fill=tk.X, side=tk.TOP)

        ttk.Label(top_frame, text="Active YARA Rules List:", font=FONT_BOLD).pack(
            side=tk.LEFT, padx=5
        )
        self.rule_combo = ttk.Combobox(top_frame, state="readonly", width=30)
        self.rule_combo.pack(side=tk.LEFT, padx=5)
        self.rule_combo.bind("<<ComboboxSelected>>", self.on_rule_select)

        add_rule_btn = ttk.Button(top_frame, text="Add Rule", command=self.add_new_rule)
        add_rule_btn.pack(side=tk.LEFT, padx=3)

        dup_rule_btn = ttk.Button(
            top_frame, text="Duplicate", command=self.duplicate_rule
        )
        dup_rule_btn.pack(side=tk.LEFT, padx=3)

        del_rule_btn = ttk.Button(top_frame, text="Delete", command=self.delete_rule)
        del_rule_btn.pack(side=tk.LEFT, padx=3)

        load_rule_btn = ttk.Button(
            top_frame, text="Load File", command=self.load_from_file
        )
        load_rule_btn.pack(side=tk.LEFT, padx=3)

        ttk.Separator(top_frame, orient="vertical").pack(
            side=tk.LEFT, fill=tk.Y, padx=8, pady=2
        )

        self.undo_btn = ttk.Button(
            top_frame, text="Undo", width=6, command=self.undo, state=tk.DISABLED
        )
        self.undo_btn.pack(side=tk.LEFT, padx=3)
        ToolTip(self.undo_btn, "Undo the last edit (Ctrl+Z).")

        self.redo_btn = ttk.Button(
            top_frame, text="Redo", width=6, command=self.redo, state=tk.DISABLED
        )
        self.redo_btn.pack(side=tk.LEFT, padx=3)
        ToolTip(self.redo_btn, "Redo (Ctrl+Y or Ctrl+Shift+Z).")

        discard_btn = ttk.Button(
            top_frame, text="Discard Session", command=self.discard_session
        )
        discard_btn.pack(side=tk.LEFT, padx=(12, 3))
        ToolTip(
            discard_btn,
            "Delete the autosaved session and start over from one blank rule.",
        )

        # Columns container (Exactly 2 columns now)
        main_paned = ttk.Frame(self.main_scroll_frame, padding=5)
        main_paned.pack(fill=tk.BOTH, expand=True, side=tk.TOP)

        # Column 1: Metadata, Breakpoints, and Global Options
        col1 = ttk.Frame(main_paned, width=600, padding=5)
        col1.pack(fill=tk.BOTH, side=tk.LEFT, expand=True)
        self.build_metadata_panel(col1)
        self.build_breakpoints_panel(col1)
        self.build_global_options_panel(col1)

        # Column 2: Strings, Interactive Byte Explorer, and YARA Preview
        col2 = ttk.Frame(main_paned, width=700, padding=5)
        col2.pack(fill=tk.BOTH, side=tk.LEFT, expand=True)
        self.build_strings_panel(col2)
        self.build_byte_explorer_panel(col2)
        self.build_condition_panel(col2)
        self.build_preview_panel(col2)

        # Bottom pane: Warnings & Info Console
        bottom_frame = ttk.LabelFrame(
            self.main_scroll_frame,
            text="CAPE Options Validation & Intelligence Logs",
            padding=8,
        )
        bottom_frame.pack(fill=tk.X, side=tk.BOTTOM, padx=10, pady=10)

        self.warning_text = tk.Text(
            bottom_frame,
            height=5,
            bg=BG_INPUT,
            fg=ACCENT_ORANGE,
            font=FONT_CODE,
            relief="solid",
            bd=1,
        )
        self.warning_text.pack(fill=tk.X, side=tk.TOP)
        self.warning_text.insert(
            tk.END, "[*] Validation Engine initialized. Ready to check rules.\n"
        )
        self.warning_text.config(state=tk.DISABLED)

    # ---------------------------------------------------------------------------
    # Panel Builders
    # ---------------------------------------------------------------------------
    def build_metadata_panel(self, parent):
        frame = ttk.LabelFrame(parent, text="YARA Metadata", padding=10)
        frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        def add_row(label, var, row):
            ttk.Label(frame, text=label, foreground=FG_SECONDARY).grid(
                row=row, column=0, sticky=tk.W, pady=3, padx=2
            )
            entry = tk.Entry(
                frame,
                textvariable=var,
                bg=BG_INPUT,
                fg=FG_PRIMARY,
                disabledbackground=BG_MAIN,
                disabledforeground=FG_SECONDARY,
                insertbackground=FG_PRIMARY,
                relief="solid",
                bd=1,
                font=FONT_UI,
            )
            entry.grid(row=row, column=1, sticky=tk.EW, pady=3, padx=2)
            entry.bind("<KeyRelease>", self.on_metadata_change)

        frame.columnconfigure(1, weight=1)
        self.meta_name = tk.StringVar()
        self.meta_author = tk.StringVar()
        self.meta_desc = tk.StringVar()
        self.meta_hash = tk.StringVar()

        add_row("Rule Name:", self.meta_name, 0)
        add_row("Author:", self.meta_author, 1)
        add_row("Description:", self.meta_desc, 2)
        add_row("Ref Hash:", self.meta_hash, 3)

    def build_global_options_panel(self, parent):
        frame = ttk.LabelFrame(
            parent, text="CAPE Global Directives (cape_options)", padding=10
        )
        frame.pack(fill=tk.BOTH, expand=True, side=tk.TOP, pady=5)

        canvas = tk.Canvas(frame, bg=BG_MAIN, highlightthickness=0)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        scroll_frame = ttk.Frame(canvas)

        scroll_frame.bind(
            "<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Variables
        self.opt_clear = tk.BooleanVar(value=False)
        self.opt_count = tk.StringVar(value="0")
        self.opt_dump_limit = tk.StringVar(value="10")
        self.opt_log_exceptions = tk.BooleanVar(value=False)
        self.opt_no_stealth = tk.BooleanVar(value=False)
        self.opt_force_sleepskip = tk.BooleanVar(value=False)
        self.opt_full_logs = tk.BooleanVar(value=False)
        self.opt_ntdll_protect = tk.BooleanVar(value=False)
        self.opt_hook_protect = tk.BooleanVar(value=False)
        self.opt_exclude_apis = tk.StringVar(value="")
        self.opt_include_apis = tk.StringVar(value="")
        self.opt_sysbpmode = tk.StringVar(value="")
        self.opt_softbpmode = tk.StringVar(value="")
        self.opt_dumpsize = tk.StringVar(value="")

        row = 0

        def add_check(label, var, help_text):
            nonlocal row
            cb = ttk.Checkbutton(
                scroll_frame, text=label, variable=var, command=self.trigger_update
            )
            cb.grid(row=row, column=0, columnspan=2, sticky=tk.W, pady=3)
            ToolTip(cb, help_text)
            row += 1

        def add_section(title):
            nonlocal row
            ttk.Label(
                scroll_frame, text=title, foreground=ACCENT_RED, font=FONT_BOLD
            ).grid(row=row, column=0, columnspan=2, sticky=tk.W, pady=(12, 2))
            row += 1

        def add_entry(label, var, help_text):
            nonlocal row
            lbl = ttk.Label(scroll_frame, text=label, foreground=FG_SECONDARY)
            lbl.grid(row=row, column=0, sticky=tk.W, pady=3)
            ToolTip(lbl, help_text)

            entry = tk.Entry(
                scroll_frame,
                textvariable=var,
                bg=BG_INPUT,
                fg=FG_PRIMARY,
                disabledbackground=BG_MAIN,
                disabledforeground=FG_SECONDARY,
                insertbackground=FG_PRIMARY,
                relief="solid",
                bd=1,
                font=FONT_UI,
                width=15,
            )
            entry.grid(row=row, column=1, sticky=tk.E, pady=3)
            entry.bind("<KeyRelease>", self.trigger_update)
            row += 1

        add_check(
            "clear (Reset previous breakpoints)",
            self.opt_clear,
            "Resets prior breakpoints. Highly recommended to place first.",
        )
        add_check(
            "log-exceptions (Log SEH/VEH)",
            self.opt_log_exceptions,
            "Log system-level exceptions during runtime.",
        )
        add_check(
            "no-stealth (Disable stealth)",
            self.opt_no_stealth,
            "Disable CAPE's anti-anti-VM/sandbox stealth shielding.",
        )
        add_check(
            "force-sleepskip (Skip sleeps)",
            self.opt_force_sleepskip,
            "Force-bypass Sleep() routines execution.",
        )
        add_check(
            "full-logs (Disable suppression)",
            self.opt_full_logs,
            "Logs all debugger operations before network/file operations.",
        )
        add_check(
            "ntdll-protect (Protect ntdll)",
            self.opt_ntdll_protect,
            "Write-protect ntdll.dll code block in target memory.",
        )
        add_check(
            "hook-protect (Protect hooks)",
            self.opt_hook_protect,
            "Ensure hooks are not overwritten by malware packing loops.",
        )

        cb_softbpmode = ttk.Checkbutton(
            scroll_frame,
            text="Soft BP Mode (softbpmode)",
            variable=self.opt_softbpmode,
            onvalue="1",
            offvalue="",
            command=self.trigger_update
        )
        cb_softbpmode.grid(row=row, column=0, columnspan=2, sticky=tk.W, pady=3)
        ToolTip(cb_softbpmode, "Mode for software breakpoints. Use 1 to change BP behavior.")
        row += 1

        add_entry(
            "API Count Limit:",
            self.opt_count,
            "Number of API calls to log. Use 0 to run fast and quiet.",
        )
        add_entry(
            "Dump Limit:",
            self.opt_dump_limit,
            "Maximum number of memory buffers/PEs CAPE can dump.",
        )
        add_entry(
            "Dump Size (dumpsize):",
            self.opt_dumpsize,
            "Register or numeric constant specifying the global dump size (e.g. ebx or 0x1000).",
        )
        add_entry(
            "Syscall BP Mode (sysbpmode):",
            self.opt_sysbpmode,
            "Mode for syscall breakpoints. Use 1 for indirect syscalls.",
        )
        add_entry(
            "Exclude APIs:",
            self.opt_exclude_apis,
            "Colon-separated list of APIs to ignore hooking (e.g. Sleep:GetTickCount).",
        )
        add_entry(
            "Include APIs:",
            self.opt_include_apis,
            "Colon-separated list of APIs to strictly monitor (reduces noise).",
        )

        self.opt_extra_bools = {}
        self.opt_extra_entries = {}

        for group_title, items in EXTRA_OPTION_GROUPS:
            add_section(group_title)
            for kind, key, label, help_text in items:
                if kind == "bool":
                    var = tk.BooleanVar(value=False)
                    self.opt_extra_bools[key] = var
                    add_check(label, var, help_text)
                else:
                    var = tk.StringVar(value="")
                    self.opt_extra_entries[key] = var
                    add_entry(label, var, help_text)

    def build_strings_panel(self, parent):
        frame = ttk.LabelFrame(
            parent, text="YARA Search Patterns (Strings)", padding=10
        )
        frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        list_frame = ttk.Frame(frame)
        list_frame.pack(fill=tk.X, side=tk.TOP)

        self.strings_listbox = tk.Listbox(
            list_frame,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            selectbackground=ACCENT_RED,
            selectforeground=BG_MAIN,
            height=4,
            font=FONT_CODE,
            relief="solid",
            bd=1,
        )
        self.strings_listbox.pack(fill=tk.X, side=tk.TOP, expand=True)
        self.strings_listbox.bind("<<ListboxSelect>>", self.on_string_select)

        btn_frame = ttk.Frame(list_frame)
        btn_frame.pack(fill=tk.X, side=tk.TOP, pady=(4, 0))

        add_text_btn = ttk.Button(
            btn_frame, text="+ Text", width=8, command=self.add_text_string
        )
        add_text_btn.pack(side=tk.LEFT, padx=2)

        add_bytes_btn = ttk.Button(
            btn_frame, text="+ Bytes", width=8, command=self.add_bytes_pattern
        )
        add_bytes_btn.pack(side=tk.LEFT, padx=2)

        yarg_btn = ttk.Button(
            btn_frame, text="From Code", width=10, command=self.open_yarg_dialog
        )
        yarg_btn.pack(side=tk.LEFT, padx=2)
        ToolTip(
            yarg_btn,
            "Paste x86/x64 instruction bytes and generate a parameterized hex pattern.",
        )

        up_btn = ttk.Button(btn_frame, text="▲", width=4, command=self.move_string_up)
        up_btn.pack(side=tk.LEFT, padx=2)

        down_btn = ttk.Button(
            btn_frame, text="▼", width=4, command=self.move_string_down
        )
        down_btn.pack(side=tk.LEFT, padx=2)

        del_btn = ttk.Button(btn_frame, text="✕", width=4, command=self.delete_string)
        del_btn.pack(side=tk.LEFT, padx=2)

        edit_frame = ttk.Frame(frame, padding=5)
        edit_frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        ttk.Label(edit_frame, text="Name:", foreground=FG_SECONDARY).grid(
            row=0, column=0, sticky=tk.W
        )
        self.str_name_var = tk.StringVar()
        self.str_name_entry = tk.Entry(
            edit_frame,
            textvariable=self.str_name_var,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            disabledbackground=BG_MAIN,
            disabledforeground=FG_SECONDARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
        )
        self.str_name_entry.grid(row=0, column=1, sticky=tk.EW, padx=5, pady=2)
        self.str_name_entry.bind("<KeyRelease>", self.on_string_edit)

        ttk.Label(edit_frame, text="Text String:", foreground=FG_SECONDARY).grid(
            row=1, column=0, sticky=tk.W
        )
        self.str_text_var = tk.StringVar()
        self.str_text_entry = tk.Entry(
            edit_frame,
            textvariable=self.str_text_var,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            disabledbackground=BG_MAIN,
            disabledforeground=FG_SECONDARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
        )
        self.str_text_entry.grid(row=1, column=1, sticky=tk.EW, padx=5, pady=2)
        self.str_text_entry.bind("<KeyRelease>", self.on_string_edit)

        ttk.Label(edit_frame, text="Byte/Hex Pattern:", foreground=FG_SECONDARY).grid(
            row=2, column=0, sticky=tk.NW, pady=3
        )
        self.str_bytes_text = tk.Text(
            edit_frame,
            height=2,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
        )
        self.str_bytes_text.grid(row=2, column=1, sticky=tk.EW, padx=5, pady=2)
        self.str_bytes_text.bind("<KeyRelease>", self.on_string_edit)
        self.str_bytes_text.bind("<FocusOut>", self.on_bytes_focus_out)

        # Row 3: modifiers
        ttk.Label(edit_frame, text="Modifiers:", foreground=FG_SECONDARY).grid(
            row=3, column=0, sticky=tk.W, pady=3
        )
        mod_frame = ttk.Frame(edit_frame)
        mod_frame.grid(row=3, column=1, sticky=tk.W, padx=5, pady=2)

        self.str_ascii_var = tk.BooleanVar(value=False)
        self.str_wide_var = tk.BooleanVar(value=False)
        self.str_nocase_var = tk.BooleanVar(value=False)
        self.str_fullword_var = tk.BooleanVar(value=False)
        self.str_private_var = tk.BooleanVar(value=False)
        self.str_xor_var = tk.BooleanVar(value=False)
        self.str_base64_var = tk.BooleanVar(value=False)
        self.str_base64wide_var = tk.BooleanVar(value=False)

        self.ascii_cb = ttk.Checkbutton(
            mod_frame,
            text="ascii",
            variable=self.str_ascii_var,
            command=self.on_string_edit,
        )
        self.ascii_cb.pack(side=tk.LEFT, padx=5)

        self.wide_cb = ttk.Checkbutton(
            mod_frame,
            text="wide",
            variable=self.str_wide_var,
            command=self.on_string_edit,
        )
        self.wide_cb.pack(side=tk.LEFT, padx=5)

        self.nocase_cb = ttk.Checkbutton(
            mod_frame,
            text="nocase",
            variable=self.str_nocase_var,
            command=self.on_string_edit,
        )
        self.nocase_cb.pack(side=tk.LEFT, padx=5)

        self.fullword_cb = ttk.Checkbutton(
            mod_frame,
            text="fullword",
            variable=self.str_fullword_var,
            command=self.on_string_edit,
        )
        self.fullword_cb.pack(side=tk.LEFT, padx=5)

        self.private_cb = ttk.Checkbutton(
            mod_frame,
            text="private",
            variable=self.str_private_var,
            command=self.on_string_edit,
        )
        self.private_cb.pack(side=tk.LEFT, padx=5)

        self.xor_cb = ttk.Checkbutton(
            mod_frame,
            text="xor",
            variable=self.str_xor_var,
            command=self.on_string_edit,
        )
        self.xor_cb.pack(side=tk.LEFT, padx=5)

        self.base64_cb = ttk.Checkbutton(
            mod_frame,
            text="base64",
            variable=self.str_base64_var,
            command=self.on_string_edit,
        )
        self.base64_cb.pack(side=tk.LEFT, padx=5)

        self.base64wide_cb = ttk.Checkbutton(
            mod_frame,
            text="base64wide",
            variable=self.str_base64wide_var,
            command=self.on_string_edit,
        )
        self.base64wide_cb.pack(side=tk.LEFT, padx=5)

        edit_frame.columnconfigure(1, weight=1)

    def build_preview_panel(self, parent):
        frame = ttk.LabelFrame(
            parent, text="Generated YARA Rules Document Preview", padding=10
        )
        frame.pack(fill=tk.BOTH, expand=True, side=tk.TOP, pady=5)

        preview_container = ttk.Frame(frame)
        preview_container.pack(fill=tk.BOTH, expand=True, side=tk.TOP)

        self.preview_scrollbar = ttk.Scrollbar(preview_container, orient="vertical")
        self.preview_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.preview_linenos = tk.Text(
            preview_container,
            width=4,
            bg=BG_CARD,
            fg=FG_SECONDARY,
            insertbackground=BG_CARD,
            font=FONT_CODE,
            relief="solid",
            bd=1,
            wrap=tk.NONE,
            state=tk.DISABLED,
        )
        self.preview_linenos.pack(side=tk.LEFT, fill=tk.Y)
        self.preview_linenos.configure(highlightthickness=0, selectbackground=BG_CARD)
        self.preview_linenos.tag_configure("right", justify="right")
        self.preview_linenos.bind(
            "<MouseWheel>",
            lambda e: self.preview_text.yview_scroll(
                int(-1 * (e.delta / 120)), "units"
            ),
        )

        self.preview_text = tk.Text(
            preview_container,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            font=FONT_CODE,
            relief="solid",
            bd=1,
            wrap=tk.NONE,
        )
        self.preview_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.preview_text.tag_config(
            "active_rule_hl", background="#2b1414", foreground=ACCENT_RED
        )

        self.preview_text.configure(yscrollcommand=self.on_preview_scroll)
        self.preview_scrollbar.configure(command=self.sync_scroll)

        self.preview_text.bind("<<Paste>>", self.on_preview_paste)
        self.preview_text.bind("<Control-v>", self.on_preview_paste)
        self.preview_text.bind("<Control-V>", self.on_preview_paste)
        self.preview_text.bind("<KeyRelease>", lambda e: self.update_line_numbers())
        self.preview_text.bind("<Key>", self.on_preview_key)

        btn_frame = ttk.Frame(frame, padding=5)
        btn_frame.pack(fill=tk.X, side=tk.TOP)

        copy_btn = ttk.Button(
            btn_frame,
            text="Copy Document to Clipboard",
            style="Accent.TButton",
            command=self.copy_to_clipboard,
        )
        copy_btn.pack(side=tk.LEFT, padx=5)

        save_btn = ttk.Button(
            btn_frame, text="Save to File (.yar)", command=self.save_to_file
        )
        save_btn.pack(side=tk.LEFT, padx=5)

        scan_btn = ttk.Button(
            btn_frame, text="Scan Sample...", command=self.scan_sample
        )
        scan_btn.pack(side=tk.LEFT, padx=5)
        ToolTip(
            scan_btn,
            "Run this rule document against a file and report where each pattern matched.",
        )

    def build_breakpoints_panel(self, parent):
        frame = ttk.LabelFrame(parent, text="Debugger Breakpoints", padding=8)
        frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        self.notebook = ttk.Notebook(frame)
        self.notebook.pack(fill=tk.X, side=tk.TOP)
        self.notebook.bind(
            "<<NotebookTabChanged>>", lambda e: self.rebuild_byte_explorer()
        )

        self.bp_configs = []

        for i in range(4):
            bp_tab = ttk.Frame(self.notebook, padding=8)
            self.notebook.add(bp_tab, text=f"Breakpoint {i}")

            enabled_var = tk.BooleanVar(value=False)
            bp_type_var = tk.StringVar(value="bp")
            target_var = tk.StringVar(value="")
            offset_type_var = tk.StringVar(value="start")
            offset_var = tk.StringVar(value="0")
            action_var = tk.StringVar(value="")
            action_param_var = tk.StringVar(value="")
            hc_var = tk.StringVar(value="1")
            bpva_var = tk.BooleanVar(value=False)
            count_var = tk.StringVar(value="")
            dumptype_var = tk.StringVar(value="")
            instr_var = tk.StringVar(value="")

            # Row 0: Enable Breakpoint
            chk = ttk.Checkbutton(
                bp_tab,
                text="Enable Breakpoint",
                variable=enabled_var,
                command=self.trigger_update,
            )
            chk.grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=3)

            # Row 1: Type (bp, br, sysbp)
            ttk.Label(bp_tab, text="Breakpoint Type:", foreground=FG_SECONDARY).grid(
                row=1, column=0, sticky=tk.W, pady=3
            )
            # capemon only parses br0/br1 - offering br on slots 2/3 yields a
            # breakpoint it silently ignores.
            type_values = ["bp", "br", "sysbp", "softbp"] if i < 2 else ["bp", "sysbp", "softbp"]
            type_combo = ttk.Combobox(
                bp_tab,
                textvariable=bp_type_var,
                values=type_values,
                width=15,
                state="readonly",
            )
            type_combo.grid(row=1, column=1, sticky=tk.W, pady=3, padx=2)
            type_combo.bind(
                "<<ComboboxSelected>>", lambda event, idx=i: self.on_action_change(idx)
            )

            # Row 2: Target Address
            ttk.Label(bp_tab, text="Target Address:", foreground=FG_SECONDARY).grid(
                row=2, column=0, sticky=tk.W, pady=3
            )
            target_combo = ttk.Combobox(bp_tab, textvariable=target_var, width=15)
            target_combo["values"] = ["ep", "zero"] + REGISTERS
            target_combo.grid(row=2, column=1, sticky=tk.W, pady=3, padx=2)
            target_combo.bind("<<ComboboxSelected>>", self.trigger_update)
            target_combo.bind("<KeyRelease>", self.trigger_update)
            ToolTip(
                target_combo,
                "Bind to YARA string, 'ep' (Entry Point), 'zero' or exports (e.g. kernel32:VirtualAlloc)",
            )

            # Row 3: Offset Mode
            ttk.Label(bp_tab, text="Offset Mode:", foreground=FG_SECONDARY).grid(
                row=3, column=0, sticky=tk.W, pady=3
            )
            off_mode_frame = ttk.Frame(bp_tab)
            off_mode_frame.grid(row=3, column=1, sticky=tk.W, pady=3)

            rb1 = ttk.Radiobutton(
                off_mode_frame,
                text="Start Relative (+X)",
                value="start",
                variable=offset_type_var,
                command=self.trigger_update,
            )
            rb1.pack(side=tk.LEFT, padx=3)

            rb2 = ttk.Radiobutton(
                off_mode_frame,
                text="End Relative (*+Y)",
                value="end",
                variable=offset_type_var,
                command=self.trigger_update,
            )
            rb2.pack(side=tk.LEFT, padx=3)

            # Row 4: Offset Value
            ttk.Label(bp_tab, text="Offset Value:", foreground=FG_SECONDARY).grid(
                row=4, column=0, sticky=tk.W, pady=3
            )
            off_entry = tk.Entry(
                bp_tab,
                textvariable=offset_var,
                bg=BG_INPUT,
                fg=FG_PRIMARY,
                disabledbackground=BG_MAIN,
                disabledforeground=FG_SECONDARY,
                insertbackground=FG_PRIMARY,
                relief="solid",
                bd=1,
                font=FONT_UI,
                width=10,
            )
            off_entry.grid(row=4, column=1, sticky=tk.W, pady=3, padx=2)
            off_entry.bind("<KeyRelease>", self.trigger_update)

            # Row 5: Action (Hidden for sysbp)
            action_lbl = ttk.Label(
                bp_tab, text="Debugger Action:", foreground=FG_SECONDARY
            )
            action_lbl.grid(row=5, column=0, sticky=tk.W, pady=3)
            action_combo = ttk.Combobox(
                bp_tab, textvariable=action_var, width=15, state="readonly"
            )
            action_combo["values"] = ACTIONS
            action_combo.grid(row=5, column=1, sticky=tk.W, pady=3, padx=2)
            action_combo.bind(
                "<<ComboboxSelected>>", lambda event, idx=i: self.on_action_change(idx)
            )

            # Row 6: Action Parameter (Hidden for sysbp)
            param_frame = ttk.Frame(bp_tab)
            param_frame.grid(row=6, column=0, columnspan=2, sticky=tk.W, pady=3)

            param_lbl = ttk.Label(
                param_frame, text="Parameter:", foreground=FG_SECONDARY
            )
            param_lbl.pack(side=tk.LEFT, padx=2)

            param_combo = ttk.Combobox(
                param_frame, values=REGISTERS, textvariable=action_param_var, width=15
            )
            param_combo.pack(side=tk.LEFT, padx=2)
            param_combo.bind("<<ComboboxSelected>>", self.trigger_update)
            param_combo.bind("<KeyRelease>", self.trigger_update)

            # Row 7: Hit Count (Hidden for sysbp)
            hc_lbl = ttk.Label(bp_tab, text="Hit Count (hc):", foreground=FG_SECONDARY)
            hc_lbl.grid(row=7, column=0, sticky=tk.W, pady=3)
            hc_entry = tk.Entry(
                bp_tab,
                textvariable=hc_var,
                bg=BG_INPUT,
                fg=FG_PRIMARY,
                disabledbackground=BG_MAIN,
                disabledforeground=FG_SECONDARY,
                insertbackground=FG_PRIMARY,
                relief="solid",
                bd=1,
                font=FONT_UI,
                width=10,
            )
            hc_entry.grid(row=7, column=1, sticky=tk.W, pady=3, padx=2)
            hc_entry.bind("<KeyRelease>", self.trigger_update)

            # Row 8: Slot-indexed options - only meaningful for bp/br slots, since
            # sysbp and softbp are emitted as combined colon-lists without an index.
            adv_frame = ttk.Frame(bp_tab)
            adv_frame.grid(row=8, column=0, columnspan=2, sticky=tk.W, pady=3)

            bpva_cb = ttk.Checkbutton(
                adv_frame,
                text=f"Target is a virtual address (bpva{i})",
                variable=bpva_var,
                command=self.trigger_update,
            )
            bpva_cb.grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=2)
            ToolTip(
                bpva_cb,
                "Interpret the target as an absolute virtual address instead of a module-relative offset.",
            )

            def add_adv_entry(row, label, var, help_text, frame=adv_frame):
                lbl = ttk.Label(frame, text=label, foreground=FG_SECONDARY)
                lbl.grid(row=row, column=0, sticky=tk.W, pady=2)
                ToolTip(lbl, help_text)
                ent = tk.Entry(
                    frame,
                    textvariable=var,
                    bg=BG_INPUT,
                    fg=FG_PRIMARY,
                    disabledbackground=BG_MAIN,
                    disabledforeground=FG_SECONDARY,
                    insertbackground=FG_PRIMARY,
                    relief="solid",
                    bd=1,
                    font=FONT_UI,
                    width=18,
                )
                ent.grid(row=row, column=1, sticky=tk.W, pady=2, padx=2)
                ent.bind("<KeyRelease>", self.trigger_update)

            add_adv_entry(
                1,
                f"Step Limit (count{i}):",
                count_var,
                "Instruction step limit for this breakpoint's trace. This is NOT the hit count.",
            )
            add_adv_entry(
                2,
                f"Dump Type (dumptype{i}):",
                dumptype_var,
                "Numeric dump type applied to payloads dumped by this breakpoint.",
            )
            add_adv_entry(
                3,
                f"Instruction (instr{i}):",
                instr_var,
                "Break when this instruction is stepped over (e.g. 'rdtsc').",
            )

            self.bp_configs.append(
                {
                    "enabled": enabled_var,
                    "bp_type": bp_type_var,
                    "target": target_var,
                    "offset_type": offset_type_var,
                    "offset": offset_var,
                    "action": action_var,
                    "action_param": action_param_var,
                    "hc": hc_var,
                    "bpva": bpva_var,
                    "count": count_var,
                    "dumptype": dumptype_var,
                    "instr": instr_var,
                    "target_combo": target_combo,
                    "param_frame": param_frame,
                    "param_lbl": param_lbl,
                    "param_combo": param_combo,
                    "action_lbl": action_lbl,
                    "action_combo": action_combo,
                    "hc_lbl": hc_lbl,
                    "hc_entry": hc_entry,
                    "adv_frame": adv_frame,
                }
            )

            param_frame.grid_forget()

    def build_byte_explorer_panel(self, parent):
        frame = ttk.LabelFrame(
            parent, text="Interactive Byte Offset Explorer", padding=10
        )
        frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        ctrl_frame = ttk.Frame(frame)
        ctrl_frame.pack(fill=tk.X, side=tk.TOP, pady=2)

        legend_lbl = ttk.Label(
            ctrl_frame,
            text="[Wildcards in red]",
            foreground=ACCENT_RED,
            font=("Segoe UI", 9, "italic"),
        )
        legend_lbl.pack(side=tk.LEFT, padx=(0, 10))

        target_legend = tk.Label(
            ctrl_frame,
            text=" BP Target ",
            bg="#0f766e",
            fg="#ffffff",
            font=("Segoe UI", 8, "bold"),
            relief="solid",
            bd=1,
        )
        target_legend.pack(side=tk.LEFT, padx=5)

        dump_legend = tk.Label(
            ctrl_frame,
            text=" Dump Param ",
            bg="#1d4ed8",
            fg="#ffffff",
            font=("Segoe UI", 8, "bold"),
            relief="solid",
            bd=1,
        )
        dump_legend.pack(side=tk.LEFT, padx=5)

        both_legend = tk.Label(
            ctrl_frame,
            text=" Both ",
            bg="#6d28d9",
            fg="#ffffff",
            font=("Segoe UI", 8, "bold"),
            relief="solid",
            bd=1,
        )
        both_legend.pack(side=tk.LEFT, padx=5)

        scan_legend = tk.Label(
            ctrl_frame,
            text=" Scan-resolved ",
            bg="#78350f",
            fg="#fde68a",
            font=("Segoe UI", 8, "bold"),
            relief="solid",
            bd=1,
        )
        scan_legend.pack(side=tk.LEFT, padx=5)
        ToolTip(
            scan_legend,
            "After 'Scan Sample...', wildcard cells show the byte the sample actually had there.",
        )

        arch_chk = ttk.Checkbutton(
            ctrl_frame,
            text="x64",
            variable=self.explorer_x64,
            command=self.rebuild_byte_explorer,
        )
        arch_chk.pack(side=tk.RIGHT, padx=5)
        ToolTip(
            arch_chk,
            "Disassemble as x64 (checked) or x86/32-bit (unchecked).",
        )

        instructions = ttk.Label(
            frame,
            text="Bytes are disassembled to x86/x64; wildcards stay as placeholders. Click any byte to bind its offset to the active breakpoint target (or the focused Dump parameter):",
            foreground=FG_SECONDARY,
            font=("Segoe UI", 9),
        )
        instructions.pack(fill=tk.X, side=tk.TOP, pady=3)

        self.canvas_grid = tk.Canvas(
            frame,
            bg=BG_INPUT,
            highlightthickness=1,
            highlightbackground=BG_CARD,
            height=180,
        )
        grid_scroll = ttk.Scrollbar(
            frame, orient="vertical", command=self.canvas_grid.yview
        )

        self.grid_frame = tk.Frame(self.canvas_grid, bg=BG_INPUT)
        self.grid_frame.bind(
            "<Configure>",
            lambda e: self.canvas_grid.configure(
                scrollregion=self.canvas_grid.bbox("all")
            ),
        )

        self.canvas_grid.create_window((0, 0), window=self.grid_frame, anchor="nw")
        self.canvas_grid.configure(yscrollcommand=grid_scroll.set)

        self.canvas_grid.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, pady=5)
        grid_scroll.pack(side=tk.RIGHT, fill=tk.Y, pady=5)

    def build_condition_panel(self, parent):
        frame = ttk.LabelFrame(parent, text="YARA Condition", padding=10)
        frame.pack(fill=tk.X, side=tk.TOP, pady=5)

        self.condition_text = tk.Text(
            frame,
            height=3,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            font=FONT_CODE,
            relief="solid",
            bd=1,
        )
        self.condition_text.pack(fill=tk.X, expand=True)
        self.condition_text.bind("<KeyRelease>", self.on_condition_edit)

    def on_condition_edit(self, event=None):
        if self.rules:
            rule = self.rules[self.selected_rule_idx]
            rule["condition"] = self.condition_text.get("1.0", tk.END).strip()
        self.trigger_update()

    # ---------------------------------------------------------------------------
    # Action Parameter Visibility logic
    # ---------------------------------------------------------------------------
    def on_action_change(self, bp_idx):
        cfg = self.bp_configs[bp_idx]
        bp_type = cfg["bp_type"].get()

        if bp_type == "sysbp":
            # Hide action and hit count inputs for syscall breakpoints
            cfg["action_lbl"].grid_remove()
            cfg["action_combo"].grid_remove()
            cfg["param_frame"].grid_remove()
            cfg["hc_lbl"].grid_remove()
            cfg["hc_entry"].grid_remove()
            cfg["adv_frame"].grid_remove()
        elif bp_type == "softbp":
            # Show action, hide hit count inputs
            cfg["action_lbl"].grid(row=5, column=0, sticky=tk.W, pady=3)
            cfg["action_combo"].grid(row=5, column=1, sticky=tk.W, pady=3, padx=2)
            cfg["hc_lbl"].grid_remove()
            cfg["hc_entry"].grid_remove()
            cfg["adv_frame"].grid_remove()
        else:
            # Show action and hit count inputs
            cfg["action_lbl"].grid(row=5, column=0, sticky=tk.W, pady=3)
            cfg["action_combo"].grid(row=5, column=1, sticky=tk.W, pady=3, padx=2)
            cfg["hc_lbl"].grid(row=7, column=0, sticky=tk.W, pady=3)
            cfg["hc_entry"].grid(row=7, column=1, sticky=tk.W, pady=3, padx=2)
            cfg["adv_frame"].grid(row=8, column=0, columnspan=2, sticky=tk.W, pady=3)

        if bp_type != "sysbp":
            # Handle action parameter visibility
            action = cfg["action"].get()
            if action in ACTIONS_WITH_PARAM:
                lbl_text, values, state = ACTIONS_WITH_PARAM[action]
                cfg["param_frame"].grid(
                    row=6, column=0, columnspan=2, sticky=tk.W, pady=3
                )
                cfg["param_lbl"].configure(text=lbl_text)
                if action == "dump":
                    string_names = [s[0] for s in self.strings]
                    cfg["param_combo"].configure(
                        values=REGISTERS + string_names, state="normal"
                    )
                else:
                    cfg["param_combo"].configure(values=values, state=state)
                # Default parameter value if empty
                if not cfg["action_param"].get() and values:
                    cfg["action_param"].set(values[0])
            else:
                cfg["param_frame"].grid_remove()
                cfg["action_param"].set("")

        self.trigger_update()

    def set_bytes_text_state(self, state):
        if state == tk.NORMAL:
            self.str_bytes_text.configure(state=tk.NORMAL, bg=BG_INPUT, fg=FG_PRIMARY)
        else:
            self.str_bytes_text.configure(
                state=tk.DISABLED, bg=BG_MAIN, fg=FG_SECONDARY
            )

    # ---------------------------------------------------------------------------
    # Rules List Management Operations
    # ---------------------------------------------------------------------------
    def add_new_rule(self, initial=False):
        new_idx = len(self.rules)
        rule_name = f"Rule_{new_idx + 1}"

        new_rule = {
            "name": rule_name,
            "author": "",
            "description": "",
            "hash": "",
            "strings": [],
            "condition": "all of them",
            "global_options": default_global_options(),
            "breakpoints": default_breakpoints(),
            "dropped_breakpoints": [],
        }

        if initial:
            self.rules = [new_rule]
            self.selected_rule_idx = 0
        else:
            self.save_current_rule_state()
            self.rules.append(new_rule)
            self.selected_rule_idx = new_idx

        self.sync_rule_combobox()
        self.load_rule_state(self.selected_rule_idx)

    def duplicate_rule(self):
        if not self.rules:
            return

        self.save_current_rule_state()
        curr = self.rules[self.selected_rule_idx]

        dup = {
            "name": f"{curr['name']}_copy",
            "author": curr["author"],
            "description": curr["description"],
            "hash": curr["hash"],
            "strings": list(curr["strings"]),
            "condition": curr.get("condition", "all of them"),
            "global_options": dict(curr["global_options"]),
            "breakpoints": [dict(bp) for bp in curr["breakpoints"]],
        }

        new_idx = len(self.rules)
        self.rules.append(dup)
        self.selected_rule_idx = new_idx

        self.sync_rule_combobox()
        self.load_rule_state(new_idx)

    def delete_rule(self):
        if len(self.rules) <= 1:
            messagebox.showwarning(
                "Delete Rule", "You must keep at least one YARA rule in the list."
            )
            return

        del self.rules[self.selected_rule_idx]
        self.selected_rule_idx = max(0, self.selected_rule_idx - 1)

        self.sync_rule_combobox()
        self.load_rule_state(self.selected_rule_idx)

    def sync_rule_combobox(self):
        names = [r["name"] for r in self.rules]
        self.rule_combo["values"] = names
        self.rule_combo.current(self.selected_rule_idx)

    def on_rule_select(self, event):
        idx = self.rule_combo.current()
        if idx != -1 and idx != self.selected_rule_idx:
            self.save_current_rule_state()
            self.selected_rule_idx = idx
            self.load_rule_state(idx)

    def on_metadata_change(self, event=None):
        name = self.meta_name.get().strip()
        if name and self.rules:
            self.rules[self.selected_rule_idx]["name"] = name

            old_idx = self.selected_rule_idx
            self.sync_rule_combobox()
            self.rule_combo.current(old_idx)

        self.trigger_update()

    def save_current_rule_state(self):
        """Serializes current inputs into the selected rule dictionary."""
        if not self.rules or self.selected_rule_idx >= len(self.rules):
            return

        rule = self.rules[self.selected_rule_idx]
        rule["name"] = self.meta_name.get().strip()
        rule["author"] = self.meta_author.get().strip()
        rule["description"] = self.meta_desc.get().strip()
        rule["hash"] = self.meta_hash.get().strip()

        rule["strings"] = list(self.strings)

        # Options
        opts = rule["global_options"]
        opts["clear"] = self.opt_clear.get()
        opts["count"] = self.opt_count.get().strip()
        opts["dump-limit"] = self.opt_dump_limit.get().strip()
        opts["log-exceptions"] = self.opt_log_exceptions.get()
        opts["no-stealth"] = self.opt_no_stealth.get()
        opts["force-sleepskip"] = self.opt_force_sleepskip.get()
        opts["full-logs"] = self.opt_full_logs.get()
        opts["ntdll-protect"] = self.opt_ntdll_protect.get()
        opts["hook-protect"] = self.opt_hook_protect.get()
        opts["exclude-apis"] = self.opt_exclude_apis.get().strip()
        opts["include-apis"] = self.opt_include_apis.get().strip()
        opts["sysbpmode"] = self.opt_sysbpmode.get().strip()
        opts["softbpmode"] = self.opt_softbpmode.get().strip()
        opts["dumpsize"] = self.opt_dumpsize.get().strip()

        for key, var in self.opt_extra_bools.items():
            opts[key] = var.get()
        for key, var in self.opt_extra_entries.items():
            opts[key] = var.get().strip()

        # Breakpoints
        rule["breakpoints"] = []
        for cfg in self.bp_configs:
            bp_data = {
                "enabled": cfg["enabled"].get(),
                "bp_type": cfg["bp_type"].get(),
                "target": cfg["target"].get().strip(),
                "offset_type": cfg["offset_type"].get(),
                "offset": cfg["offset"].get().strip(),
                "action": cfg["action"].get().strip(),
                "action_param": cfg["action_param"].get().strip(),
                "hc": cfg["hc"].get().strip(),
                "bpva": cfg["bpva"].get(),
            }
            for opt_key in BP_INDEXED_ENTRY_KEYS:
                bp_data[opt_key] = cfg[opt_key].get().strip()
            rule["breakpoints"].append(bp_data)

        rule["condition"] = self.condition_text.get("1.0", tk.END).strip()

    def load_rule_state(self, idx):
        """Populates UI widgets from the chosen rule dictionary."""
        if idx >= len(self.rules):
            return

        rule = self.rules[idx]

        # Migrate old sysbp tab to slot if present and enabled
        if "sysbp" in rule and rule["sysbp"].get("enabled", False):
            sysbp_data = rule["sysbp"]
            # Find an unused slot (enabled is False)
            for bp_data in rule["breakpoints"]:
                if not bp_data.get("enabled", False):
                    bp_data["enabled"] = True
                    bp_data["bp_type"] = "sysbp"
                    bp_data["target"] = sysbp_data.get("target", "")
                    bp_data["offset_type"] = sysbp_data.get("offset_type", "start")
                    bp_data["offset"] = sysbp_data.get("offset", "0")
                    break
            # Mark it disabled so it doesn't get migrated again
            sysbp_data["enabled"] = False

        self.meta_name.set(rule["name"])
        self.meta_author.set(rule["author"])
        self.meta_desc.set(rule["description"])
        self.meta_hash.set(rule["hash"])

        # Load Condition
        condition_val = rule.get("condition", "all of them")
        self.condition_text.delete("1.0", tk.END)
        self.condition_text.insert("1.0", condition_val)

        # Load and Migrate Strings
        migrated_strings = []
        for item in rule["strings"]:
            name = item[0]
            val = item[1]
            is_bytes = False
            ascii_val, wide_val, nocase_val, fullword_val, private_val = (
                False,
                False,
                False,
                False,
                False,
            )
            xor_val, base64_val, base64wide_val = False, False, False

            if len(item) >= 11:
                (
                    is_bytes,
                    ascii_val,
                    wide_val,
                    nocase_val,
                    fullword_val,
                    private_val,
                    xor_val,
                    base64_val,
                    base64wide_val,
                ) = item[2:11]
            elif len(item) == 8:
                is_bytes, ascii_val, wide_val, nocase_val, fullword_val, private_val = (
                    item[2:8]
                )
            elif len(item) == 5:
                is_bytes, ascii_val, wide_val = item[2:5]
            elif len(item) == 4:
                is_bytes = val.strip().startswith("{") and val.strip().endswith("}")
                ascii_val, wide_val = item[2:4]
            else:
                is_bytes = val.strip().startswith("{") and val.strip().endswith("}")

            migrated_strings.append(
                (
                    name,
                    val,
                    is_bytes,
                    ascii_val,
                    wide_val,
                    nocase_val,
                    fullword_val,
                    private_val,
                    xor_val,
                    base64_val,
                    base64wide_val,
                )
            )

        self.strings = migrated_strings
        self.strings_listbox.delete(0, tk.END)
        for item in self.strings:
            self.strings_listbox.insert(tk.END, f"{item[0]} = {item[1][:30]}...")

        if self.strings:
            self.strings_listbox.select_set(0)
            self.selected_string_idx = 0
            item = self.strings[0]
            (
                name,
                val,
                is_bytes,
                ascii_val,
                wide_val,
                nocase_val,
                fullword_val,
                private_val,
                xor_val,
                base64_val,
                base64wide_val,
            ) = item

            self.str_name_var.set(name.lstrip("$"))
            if is_bytes:
                self.str_text_var.set("")
                self.str_text_entry.configure(state=tk.DISABLED)
                self.set_bytes_text_state(tk.NORMAL)
                self.str_bytes_text.delete("1.0", tk.END)
                clean_val = val.strip().lstrip("{").rstrip("}").strip()
                self.str_bytes_text.insert("1.0", clean_val)
                self.str_ascii_var.set(False)
                self.str_wide_var.set(False)
                self.str_nocase_var.set(False)
                self.str_fullword_var.set(False)
                self.str_private_var.set(False)
                self.str_xor_var.set(False)
                self.str_base64_var.set(False)
                self.str_base64wide_var.set(False)
                self.ascii_cb.configure(state=tk.DISABLED)
                self.wide_cb.configure(state=tk.DISABLED)
                self.nocase_cb.configure(state=tk.DISABLED)
                self.fullword_cb.configure(state=tk.DISABLED)
                self.private_cb.configure(state=tk.DISABLED)
                self.xor_cb.configure(state=tk.DISABLED)
                self.base64_cb.configure(state=tk.DISABLED)
                self.base64wide_cb.configure(state=tk.DISABLED)
            else:
                self.str_text_var.set(val)
                self.str_text_entry.configure(state=tk.NORMAL)
                self.str_bytes_text.delete("1.0", tk.END)
                self.set_bytes_text_state(tk.DISABLED)
                self.str_ascii_var.set(ascii_val)
                self.str_wide_var.set(wide_val)
                self.str_nocase_var.set(nocase_val)
                self.str_fullword_var.set(fullword_val)
                self.str_private_var.set(private_val)
                self.str_xor_var.set(xor_val)
                self.str_base64_var.set(base64_val)
                self.str_base64wide_var.set(base64wide_val)
                self.ascii_cb.configure(state=tk.NORMAL)
                self.wide_cb.configure(state=tk.NORMAL)
                self.nocase_cb.configure(state=tk.NORMAL)
                self.fullword_cb.configure(state=tk.NORMAL)
                self.private_cb.configure(state=tk.NORMAL)
                self.xor_cb.configure(state=tk.NORMAL)
                self.base64_cb.configure(state=tk.NORMAL)
                self.base64wide_cb.configure(state=tk.NORMAL)
        else:
            self.selected_string_idx = 0
            self.str_name_var.set("")
            self.str_text_var.set("")
            self.set_bytes_text_state(tk.NORMAL)
            self.str_bytes_text.delete("1.0", tk.END)
            self.set_bytes_text_state(tk.DISABLED)
            self.str_ascii_var.set(False)
            self.str_wide_var.set(False)
            self.str_nocase_var.set(False)
            self.str_fullword_var.set(False)
            self.str_private_var.set(False)
            self.str_xor_var.set(False)
            self.str_base64_var.set(False)
            self.str_base64wide_var.set(False)
            self.ascii_cb.configure(state=tk.DISABLED)
            self.wide_cb.configure(state=tk.DISABLED)
            self.nocase_cb.configure(state=tk.DISABLED)
            self.fullword_cb.configure(state=tk.DISABLED)
            self.private_cb.configure(state=tk.DISABLED)
            self.xor_cb.configure(state=tk.DISABLED)
            self.base64_cb.configure(state=tk.DISABLED)
            self.base64wide_cb.configure(state=tk.DISABLED)

        # Load Options
        opts = rule["global_options"]
        self.opt_clear.set(opts.get("clear", False))
        self.opt_count.set(opts.get("count", "0"))
        self.opt_dump_limit.set(opts.get("dump-limit", "10"))
        self.opt_log_exceptions.set(opts.get("log-exceptions", False))
        self.opt_no_stealth.set(opts.get("no-stealth", False))
        self.opt_force_sleepskip.set(opts.get("force-sleepskip", False))
        self.opt_full_logs.set(opts.get("full-logs", False))
        self.opt_ntdll_protect.set(opts.get("ntdll-protect", False))
        self.opt_hook_protect.set(opts.get("hook-protect", False))
        self.opt_exclude_apis.set(opts.get("exclude-apis", ""))
        self.opt_include_apis.set(opts.get("include-apis", ""))
        self.opt_sysbpmode.set(opts.get("sysbpmode", ""))
        self.opt_softbpmode.set(opts.get("softbpmode", ""))
        self.opt_dumpsize.set(opts.get("dumpsize", ""))

        for key, var in self.opt_extra_bools.items():
            var.set(opts.get(key, False))
        for key, var in self.opt_extra_entries.items():
            var.set(opts.get(key, ""))

        string_names = [s[0] for s in self.strings]

        # Load Breakpoints
        for bidx, bp_data in enumerate(rule["breakpoints"]):
            cfg = self.bp_configs[bidx]
            cfg["target_combo"]["values"] = string_names + [
                "ep",
                "zero",
                "kernel32:VirtualAlloc",
            ]

            cfg["enabled"].set(bp_data["enabled"])
            cfg["bp_type"].set(bp_data.get("bp_type", "bp"))
            cfg["target"].set(bp_data["target"])
            cfg["offset_type"].set(bp_data["offset_type"])
            cfg["offset"].set(bp_data["offset"])
            cfg["action"].set(bp_data["action"])
            cfg["action_param"].set(bp_data.get("action_param", ""))
            cfg["hc"].set(bp_data["hc"])
            cfg["bpva"].set(bp_data.get("bpva", False))
            for opt_key in BP_INDEXED_ENTRY_KEYS:
                cfg[opt_key].set(bp_data.get(opt_key, ""))

            self.on_action_change(bidx)

        # Switching rules must land before the preview is searched for the highlight
        self.apply_update()
        self.scroll_to_active_rule_in_preview()

    def scroll_to_active_rule_in_preview(self):
        if not self.rules or self.selected_rule_idx >= len(self.rules):
            return

        rule_name = self.rules[self.selected_rule_idx]["name"]
        search_pattern = f"rule {rule_name}"

        # Clear previous selection highlight tag
        self.preview_text.tag_remove("active_rule_hl", "1.0", tk.END)

        pos = self.preview_text.search(search_pattern, "1.0", tk.END)
        if pos:
            self.preview_text.see(pos)
            line_end = f"{pos} lineend"
            self.preview_text.tag_add("active_rule_hl", pos, line_end)

    def sync_scroll(self, *args):
        self.preview_text.yview(*args)
        self.preview_linenos.yview(*args)

    def on_preview_scroll(self, *args):
        self.preview_scrollbar.set(*args)
        self.preview_linenos.yview_moveto(args[0])

    def update_line_numbers(self):
        self.preview_linenos.config(state=tk.NORMAL)
        self.preview_linenos.delete("1.0", tk.END)

        content = self.preview_text.get("1.0", "end-1c")
        num_lines = len(content.splitlines()) if content else 1

        linenos_str = "\n".join(str(i) for i in range(1, num_lines + 1))

        self.preview_linenos.insert("1.0", linenos_str, "right")
        self.preview_linenos.config(state=tk.DISABLED)

        first, last = self.preview_text.yview()
        self.preview_linenos.yview_moveto(first)

    # ---------------------------------------------------------------------------
    # String Editor Handlers
    # ---------------------------------------------------------------------------
    def trigger_update(self, event=None):
        """Schedule a refresh. Rapid edits coalesce into a single pass, so typing
        does not regenerate the document, recompile it and rebuild every byte cell
        once per keystroke. Call flush_updates() before reading derived state."""
        if self._update_job is not None:
            self.after_cancel(self._update_job)
        self._update_job = self.after(UPDATE_DELAY_MS, self.apply_update)

    def apply_update(self):
        # Cancel any job still queued, otherwise calling this directly leaves an
        # orphaned timer that fires a second, redundant refresh later.
        if self._update_job is not None:
            self.after_cancel(self._update_job)
            self._update_job = None
        self.update_yara_preview()
        # Before run_validation, so retiring the session banner takes effect in the
        # console this pass rather than the next one.
        self.record_history()
        self.run_validation()
        self.rebuild_byte_explorer()

    def flush_updates(self):
        """Run a pending refresh now, so the preview reflects the current state."""
        if self._update_job is not None:
            self.after_cancel(self._update_job)
            self._update_job = None
            self.apply_update()

    # ---------------------------------------------------------------------------
    # Undo / Redo history and session persistence
    # ---------------------------------------------------------------------------
    def state_key(self):
        """Fingerprint of the live state. Cheap enough to run on every refresh, and
        lets us skip the deepcopy entirely when a refresh changed nothing."""
        return json.dumps(
            {"selected": self.selected_rule_idx, "rules": self.rules},
            sort_keys=True,
            default=str,
        )

    def snapshot_state(self):
        """The full editable state: every rule plus which one is selected."""
        self.save_current_rule_state()
        self._last_history_key = self.state_key()
        return {
            "selected": self.selected_rule_idx,
            "rules": copy.deepcopy(self.rules),
        }

    def record_history(self):
        """Called once per coalesced refresh, so a burst of typing is one undo step."""
        if self._suspend_history:
            return

        self.save_current_rule_state()
        key = self.state_key()
        if key == self._last_history_key:
            return  # this refresh changed nothing worth remembering
        self._last_history_key = key
        self._session_notice = None  # first real edit retires the restore banner

        self._undo_stack.append(
            {"selected": self.selected_rule_idx, "rules": copy.deepcopy(self.rules)}
        )
        if len(self._undo_stack) > HISTORY_LIMIT:
            self._undo_stack.pop(0)
        self._redo_stack.clear()
        self.update_history_buttons()
        self.save_session()

    def restore_snapshot(self, snap):
        self.rules = copy.deepcopy(snap["rules"])
        self.selected_rule_idx = max(0, min(snap["selected"], len(self.rules) - 1))

        self._suspend_history = True
        try:
            self.sync_rule_combobox()
            self.load_rule_state(self.selected_rule_idx)
        finally:
            self._suspend_history = False

        # Otherwise the next refresh would compare against the pre-undo state
        self._last_history_key = self.state_key()

    def undo(self, event=None):
        self.flush_updates()
        if len(self._undo_stack) < 2:
            return "break"
        self._redo_stack.append(self._undo_stack.pop())
        self.restore_snapshot(self._undo_stack[-1])
        self.update_history_buttons()
        self.save_session()
        return "break"

    def redo(self, event=None):
        self.flush_updates()
        if not self._redo_stack:
            return "break"
        snap = self._redo_stack.pop()
        self._undo_stack.append(snap)
        self.restore_snapshot(snap)
        self.update_history_buttons()
        self.save_session()
        return "break"

    def update_history_buttons(self):
        self.undo_btn.configure(
            state=tk.NORMAL if len(self._undo_stack) > 1 else tk.DISABLED
        )
        self.redo_btn.configure(
            state=tk.NORMAL if self._redo_stack else tk.DISABLED
        )

    def save_session(self):
        path = session_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            payload = {
                "version": SESSION_VERSION,
                "saved": time.strftime("%Y-%m-%d %H:%M:%S"),
                "selected": self.selected_rule_idx,
                "rules": self.rules,
            }
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=1, default=str)
            os.replace(tmp, path)
        except OSError:
            # Autosave is a convenience; a failure here must never block editing.
            pass

    def load_session(self):
        """Restore the last session. Returns the saved timestamp, or None."""
        path = session_path()
        if not os.path.isfile(path):
            return None

        try:
            with open(path, "r", encoding="utf-8") as f:
                payload = json.load(f)
        except (OSError, ValueError):
            return None

        if payload.get("version") != SESSION_VERSION:
            return None
        rules = payload.get("rules")
        if not isinstance(rules, list) or not rules:
            return None

        for rule in rules:
            if not isinstance(rule, dict):
                return None

            # JSON turns the string tuples into lists; put them back.
            rule["strings"] = [tuple(s) for s in rule.get("strings", [])]

            for key, default in (
                ("name", "Rule_1"),
                ("author", ""),
                ("description", ""),
                ("hash", ""),
                ("condition", "all of them"),
            ):
                rule.setdefault(key, default)
            rule.setdefault("dropped_breakpoints", [])

            merged = default_global_options()
            merged.update(rule.get("global_options", {}))
            rule["global_options"] = merged

            # Normalise to exactly 4 fully-populated slots - load_rule_state indexes
            # bp_configs by position, so a short or long list would break it.
            slots = default_breakpoints()
            for i, saved in enumerate(rule.get("breakpoints", [])[:4]):
                if isinstance(saved, dict):
                    slots[i].update(saved)
            rule["breakpoints"] = slots

        self.rules = rules
        self.selected_rule_idx = max(0, min(payload.get("selected", 0), len(rules) - 1))

        self._suspend_history = True
        try:
            self.sync_rule_combobox()
            self.load_rule_state(self.selected_rule_idx)
        finally:
            self._suspend_history = False

        return payload.get("saved", "an earlier run")

    def discard_session(self):
        if not messagebox.askyesno(
            "Discard Session",
            "Delete the autosaved session and start from a single blank rule?\n\n"
            "Anything you have not saved to a .yar file will be lost.",
        ):
            return

        try:
            os.remove(session_path())
        except OSError:
            pass

        self._suspend_history = True
        try:
            self.rules = []
            self.selected_rule_idx = 0
            self.add_new_rule(initial=True)
        finally:
            self._suspend_history = False

        self._undo_stack = [self.snapshot_state()]
        self._redo_stack = []
        self.update_history_buttons()

    def on_close(self):
        """Make sure a pending edit reaches the autosave before the window goes."""
        self.flush_updates()
        self.save_session()
        self.destroy()

    def destroy(self):
        # A queued refresh would fire into a dead interpreter and raise
        # 'invalid command name ...apply_update' on the way out.
        job = getattr(self, "_update_job", None)
        if job is not None:
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass
            self._update_job = None
        super().destroy()

    def update_checkbox_states(self, val):
        pass

    def on_string_select(self, event):
        selection = self.strings_listbox.curselection()
        if selection:
            self.selected_string_idx = selection[0]
            item = self.strings[self.selected_string_idx]

            name = item[0]
            val = item[1]
            is_bytes = False
            ascii_val, wide_val, nocase_val, fullword_val, private_val = (
                False,
                False,
                False,
                False,
                False,
            )
            xor_val, base64_val, base64wide_val = False, False, False

            if len(item) >= 11:
                (
                    is_bytes,
                    ascii_val,
                    wide_val,
                    nocase_val,
                    fullword_val,
                    private_val,
                    xor_val,
                    base64_val,
                    base64wide_val,
                ) = item[2:11]
            elif len(item) == 8:
                is_bytes, ascii_val, wide_val, nocase_val, fullword_val, private_val = (
                    item[2:8]
                )
            elif len(item) == 5:
                is_bytes, ascii_val, wide_val = item[2:5]
            elif len(item) == 4:
                is_bytes = val.strip().startswith("{") and val.strip().endswith("}")
                ascii_val, wide_val = item[2:4]
            else:
                is_bytes = val.strip().startswith("{") and val.strip().endswith("}")

            self.str_name_var.set(name.lstrip("$"))

            if is_bytes:
                self.str_text_var.set("")
                self.str_text_entry.configure(state=tk.DISABLED)

                self.set_bytes_text_state(tk.NORMAL)
                self.str_bytes_text.delete("1.0", tk.END)
                clean_val = val.strip().lstrip("{").rstrip("}").strip()
                self.str_bytes_text.insert("1.0", clean_val)

                self.str_ascii_var.set(False)
                self.str_wide_var.set(False)
                self.str_nocase_var.set(False)
                self.str_fullword_var.set(False)
                self.str_private_var.set(False)
                self.str_xor_var.set(False)
                self.str_base64_var.set(False)
                self.str_base64wide_var.set(False)
                self.ascii_cb.configure(state=tk.DISABLED)
                self.wide_cb.configure(state=tk.DISABLED)
                self.nocase_cb.configure(state=tk.DISABLED)
                self.fullword_cb.configure(state=tk.DISABLED)
                self.private_cb.configure(state=tk.DISABLED)
                self.xor_cb.configure(state=tk.DISABLED)
                self.base64_cb.configure(state=tk.DISABLED)
                self.base64wide_cb.configure(state=tk.DISABLED)
            else:
                self.str_text_var.set(val)
                self.str_text_entry.configure(state=tk.NORMAL)

                self.str_bytes_text.delete("1.0", tk.END)
                self.set_bytes_text_state(tk.DISABLED)

                self.str_ascii_var.set(ascii_val)
                self.str_wide_var.set(wide_val)
                self.str_nocase_var.set(nocase_val)
                self.str_fullword_var.set(fullword_val)
                self.str_private_var.set(private_val)
                self.str_xor_var.set(xor_val)
                self.str_base64_var.set(base64_val)
                self.str_base64wide_var.set(base64wide_val)
                self.ascii_cb.configure(state=tk.NORMAL)
                self.wide_cb.configure(state=tk.NORMAL)
                self.nocase_cb.configure(state=tk.NORMAL)
                self.fullword_cb.configure(state=tk.NORMAL)
                self.private_cb.configure(state=tk.NORMAL)
                self.xor_cb.configure(state=tk.NORMAL)
                self.base64_cb.configure(state=tk.NORMAL)
                self.base64wide_cb.configure(state=tk.NORMAL)

            self.rebuild_byte_explorer()

    def on_string_edit(self, event=None):
        if not self.strings or self.selected_string_idx >= len(self.strings):
            return

        raw_name = self.str_name_var.get().replace("$", "").strip()
        if "$" in self.str_name_var.get():
            cursor_pos = self.str_name_entry.index(tk.INSERT)
            dollars_before = self.str_name_var.get()[:cursor_pos].count("$")
            self.str_name_var.set(raw_name)
            self.str_name_entry.icursor(max(0, cursor_pos - dollars_before))

        name = f"${raw_name}" if raw_name else ""
        item = self.strings[self.selected_string_idx]

        if len(item) >= 5:
            is_bytes = item[2]
        else:
            is_bytes = item[1].strip().startswith("{") and item[1].strip().endswith("}")

        if is_bytes:
            raw_bytes = (
                self.str_bytes_text.get("1.0", tk.END)
                .strip()
                .replace("{", "")
                .replace("}", "")
                .strip()
            )
            current_text = self.str_bytes_text.get("1.0", tk.END).strip()
            if "{" in current_text or "}" in current_text:
                cursor_idx = self.str_bytes_text.index(tk.INSERT)
                self.str_bytes_text.delete("1.0", tk.END)
                self.str_bytes_text.insert("1.0", raw_bytes)
                try:
                    self.str_bytes_text.mark_set(tk.INSERT, cursor_idx)
                except Exception:
                    pass
            val = f"{{{raw_bytes}}}"
            ascii_val, wide_val = False, False
            nocase_val, fullword_val, private_val = False, False, False
            xor_val, base64_val, base64wide_val = False, False, False
        else:
            val = self.str_text_var.get().strip()
            ascii_val = self.str_ascii_var.get()
            wide_val = self.str_wide_var.get()
            nocase_val = self.str_nocase_var.get()
            fullword_val = self.str_fullword_var.get()
            private_val = self.str_private_var.get()
            xor_val = self.str_xor_var.get()
            base64_val = self.str_base64_var.get()
            base64wide_val = self.str_base64wide_var.get()

        self.strings[self.selected_string_idx] = (
            name,
            val,
            is_bytes,
            ascii_val,
            wide_val,
            nocase_val,
            fullword_val,
            private_val,
            xor_val,
            base64_val,
            base64wide_val,
        )

        self.strings_listbox.delete(self.selected_string_idx)
        self.strings_listbox.insert(self.selected_string_idx, f"{name} = {val[:30]}...")
        self.strings_listbox.select_set(self.selected_string_idx)

        string_names = [s[0] for s in self.strings]
        for config in self.bp_configs:
            config["target_combo"]["values"] = string_names + [
                "ep",
                "zero",
                "kernel32:VirtualAlloc",
            ]
            if config["action"].get() == "dump":
                config["param_combo"]["values"] = REGISTERS + string_names

        # trigger_update rebuilds the explorer; no need to do it twice per keystroke
        self.trigger_update()

    def on_bytes_focus_out(self, event=None):
        if not self.strings or self.selected_string_idx >= len(self.strings):
            return

        item = self.strings[self.selected_string_idx]
        if len(item) == 5:
            is_bytes = item[2]
        else:
            is_bytes = item[1].strip().startswith("{") and item[1].strip().endswith("}")

        if is_bytes:
            val = self.str_bytes_text.get("1.0", tk.END).strip()
            clean = val.replace("{", "").replace("}", "").strip()
            if val != clean:
                self.str_bytes_text.delete("1.0", tk.END)
                self.str_bytes_text.insert("1.0", clean)
                self.on_string_edit()

    def add_text_string(self):
        new_name = f"$str_{len(self.strings) + 1}"
        new_val = "default_text"
        self.strings.append(
            (
                new_name,
                new_val,
                False,
                True,
                False,
                False,
                False,
                False,
                False,
                False,
                False,
            )
        )
        self.sync_strings_listbox_and_select_last()

    def add_bytes_pattern(self):
        new_name = f"$pat_{len(self.strings) + 1}"
        new_val = "{90 90 90 90}"
        self.strings.append(
            (
                new_name,
                new_val,
                True,
                False,
                False,
                False,
                False,
                False,
                False,
                False,
                False,
            )
        )
        self.sync_strings_listbox_and_select_last()

    def open_yarg_dialog(self):
        dlg = tk.Toplevel(self)
        dlg.title("Generate Pattern from Code")
        dlg.geometry("840x700")
        dlg.configure(bg=BG_MAIN)
        dlg.transient(self)
        dlg.grab_set()

        opt_vars = {
            "gp": tk.BooleanVar(value=False),
            "x86": tk.BooleanVar(value=False),
            "keep_disp": tk.BooleanVar(value=False),
            "keep_imm": tk.BooleanVar(value=False),
            "all_imm": tk.BooleanVar(value=False),
            "strip": tk.BooleanVar(value=True),
        }
        offset_labels = {
            "Full wildcard": 0,
            "Keep last byte": 1,
            "Keep last 2 bytes": 2,
        }
        offset_var = tk.StringVar(value="Keep last byte")
        mode_var = tk.StringVar(value="hex")

        mode_frame = ttk.Frame(dlg, padding=(10, 10, 10, 0))
        mode_frame.pack(fill=tk.X)
        ttk.Label(mode_frame, text="Source:", foreground=FG_SECONDARY).pack(side=tk.LEFT)
        for mode_label, mode_value in (
            ("Hex bytes", "hex"),
            ("PE file", "file"),
            ("IDA function", "ida"),
        ):
            ttk.Radiobutton(
                mode_frame,
                text=mode_label,
                value=mode_value,
                variable=mode_var,
                command=lambda: switch_mode(),
            ).pack(side=tk.LEFT, padx=6)

        input_container = ttk.Frame(dlg, padding=(10, 6))
        input_container.pack(fill=tk.X)

        # --- Mode 1: raw hex bytes
        hex_frame = ttk.Frame(input_container)
        ttk.Label(
            hex_frame, text="Instruction bytes:", foreground=FG_SECONDARY
        ).pack(anchor=tk.W, pady=(0, 2))
        input_text = tk.Text(
            hex_frame,
            height=4,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
            wrap=tk.WORD,
        )
        input_text.pack(fill=tk.X)

        def themed_entry(parent, var, width=20):
            ent = tk.Entry(
                parent,
                textvariable=var,
                bg=BG_INPUT,
                fg=FG_PRIMARY,
                insertbackground=FG_PRIMARY,
                relief="solid",
                bd=1,
                font=FONT_CODE,
                width=width,
            )
            ent.bind("<KeyRelease>", lambda e: do_decode())
            return ent

        # --- Mode 2: PE file at an offset or RVA
        file_frame = ttk.Frame(input_container)
        path_var = tk.StringVar()
        loc_kind_var = tk.StringVar(value="offset")
        loc_var = tk.StringVar(value="0x1000")
        size_var = tk.StringVar(value="64")

        prow = ttk.Frame(file_frame)
        prow.pack(fill=tk.X, pady=2)
        ttk.Label(prow, text="PE file:", foreground=FG_SECONDARY, width=9).pack(
            side=tk.LEFT
        )
        themed_entry(prow, path_var, width=60).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )

        def browse_pe():
            chosen = filedialog.askopenfilename(
                title="Select a PE file",
                filetypes=[("Executables", "*.exe;*.dll;*.sys;*.bin"), ("All files", "*.*")],
                parent=dlg,
            )
            if chosen:
                path_var.set(chosen)
                do_decode()

        ttk.Button(prow, text="Browse...", command=browse_pe).pack(side=tk.LEFT, padx=4)

        lrow = ttk.Frame(file_frame)
        lrow.pack(fill=tk.X, pady=2)
        ttk.Label(lrow, text="Locate:", foreground=FG_SECONDARY, width=9).pack(
            side=tk.LEFT
        )
        ttk.Radiobutton(
            lrow,
            text="File offset",
            value="offset",
            variable=loc_kind_var,
            command=lambda: do_decode(),
        ).pack(side=tk.LEFT)
        ttk.Radiobutton(
            lrow,
            text="RVA",
            value="rva",
            variable=loc_kind_var,
            command=lambda: do_decode(),
        ).pack(side=tk.LEFT, padx=(4, 10))
        themed_entry(lrow, loc_var, width=14).pack(side=tk.LEFT)
        ttk.Label(lrow, text="  Size (bytes):", foreground=FG_SECONDARY).pack(
            side=tk.LEFT
        )
        themed_entry(lrow, size_var, width=8).pack(side=tk.LEFT, padx=4)

        # --- Mode 3: IDA function via MCP
        ida_frame = ttk.Frame(input_container)
        ida_var = tk.StringVar()
        irow = ttk.Frame(ida_frame)
        irow.pack(fill=tk.X, pady=2)
        ttk.Label(irow, text="Function:", foreground=FG_SECONDARY, width=9).pack(
            side=tk.LEFT
        )
        ida_entry = themed_entry(irow, ida_var, width=36)
        ida_entry.pack(side=tk.LEFT)
        ttk.Label(
            ida_frame,
            text="Name or hex address, e.g. encrypt_data or 0x14002a1e0. "
            "Requires IDA open with the MCP plugin on 127.0.0.1:13337.",
            foreground=FG_SECONDARY,
            font=("Segoe UI", 8),
            wraplength=760,
        ).pack(anchor=tk.W, pady=(2, 0))

        mode_frames = {"hex": hex_frame, "file": file_frame, "ida": ida_frame}

        def switch_mode():
            for frame in mode_frames.values():
                frame.pack_forget()
            mode_frames[mode_var.get()].pack(fill=tk.X)
            do_decode()

        opt_frame = ttk.Frame(dlg, padding=(10, 6))
        opt_frame.pack(fill=tk.X)

        flag_help = {
            "gp": "Wildcard GP register encoding (REX, ModR/M, SIB, PUSH/POP +r).",
            "x86": "Decode as 32-bit code (default is x64).",
            "keep_disp": "Do NOT wildcard displacements.",
            "keep_imm": "Do NOT wildcard stack-relative immediates.",
            "all_imm": "Wildcard every immediate unconditionally.",
            "strip": "Strip trailing ?? from the finished pattern.",
        }
        for name, var in opt_vars.items():
            cb = ttk.Checkbutton(opt_frame, text=name, variable=var)
            cb.pack(side=tk.LEFT, padx=4)
            ToolTip(cb, flag_help[name])

        off_frame = ttk.Frame(dlg, padding=(10, 0))
        off_frame.pack(fill=tk.X)
        ttk.Label(off_frame, text="Branch offsets:", foreground=FG_SECONDARY).pack(
            side=tk.LEFT
        )
        off_combo = ttk.Combobox(
            off_frame,
            textvariable=offset_var,
            values=list(offset_labels),
            state="readonly",
            width=18,
        )
        off_combo.pack(side=tk.LEFT, padx=6)

        ttk.Label(
            dlg,
            text="Decode (offset | len | bytes | pattern):",
            foreground=FG_SECONDARY,
        ).pack(anchor=tk.W, padx=10, pady=(8, 2))

        decode_text = tk.Text(
            dlg,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
            wrap=tk.NONE,
            height=12,
        )
        decode_text.pack(fill=tk.BOTH, expand=True, padx=10)
        decode_text.tag_config("warn", foreground=ACCENT_ORANGE)
        decode_text.tag_config("err", foreground=ACCENT_ERROR)

        ttk.Label(dlg, text="Pattern:", foreground=FG_SECONDARY).pack(
            anchor=tk.W, padx=10, pady=(8, 2)
        )
        pattern_text = tk.Text(
            dlg,
            height=3,
            bg=BG_INPUT,
            fg=ACCENT_RED,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
            wrap=tk.WORD,
        )
        pattern_text.pack(fill=tk.X, padx=10)

        state = {"pattern": "", "blocks": [], "threshold": 0}

        def write_instrs(instrs, indent=""):
            for instr in instrs:
                raw = " ".join(f"{b:02X}" for b in instr.raw)
                decode_text.insert(
                    tk.END,
                    f"{indent}{instr.offset:4d}  {instr.length:2d}  {raw:<26}  "
                    f"{' '.join(instr.tokens)}\n",
                )

        def parse_int_field(var, label):
            raw = var.get().strip()
            if not raw:
                raise ValueError(f"{label} is empty")
            try:
                return int(raw, 0)
            except ValueError:
                raise ValueError(f"{label} '{raw}' is not a number")

        def do_decode(event=None):
            opts = YargOptions(
                offset_mode=offset_labels[offset_var.get()],
                **{k: v.get() for k, v in opt_vars.items()},
            )
            decode_text.delete("1.0", tk.END)
            pattern_text.delete("1.0", tk.END)
            state["pattern"] = ""
            state["blocks"] = []
            state["threshold"] = 0

            mode = mode_var.get()
            try:
                if mode == "hex":
                    pattern, instrs, warnings = generate(
                        input_text.get("1.0", tk.END), opts
                    )
                elif mode == "file":
                    if not path_var.get().strip():
                        return
                    loc = parse_int_field(loc_var, "Location")
                    size = parse_int_field(size_var, "Size")
                    kwargs = {"size": size}
                    kwargs["rva" if loc_kind_var.get() == "rva" else "offset"] = loc
                    pattern, instrs, warnings = generate_from_file(
                        path_var.get().strip(), opts, **kwargs
                    )
                else:
                    if not ida_var.get().strip():
                        return
                    blocks, threshold, warnings = generate_from_ida(
                        ida_var.get().strip(), opts
                    )
                    state["blocks"] = blocks
                    state["threshold"] = threshold
                    for idx, blk in enumerate(blocks):
                        decode_text.insert(
                            tk.END, f"$block_{idx}  @ 0x{blk['start']:X}\n"
                        )
                        write_instrs(blk["instrs"], indent="   ")
                        decode_text.insert(tk.END, f"   => {blk['pattern']}\n\n")
                    for msg in warnings:
                        decode_text.insert(tk.END, f"[!] {msg}\n", "warn")
                    pattern_text.insert(
                        tk.END,
                        f"{len(blocks)} block pattern(s), condition: "
                        f"{threshold} of ($block_*)",
                    )
                    return
            except (ValueError, OSError) as exc:
                decode_text.insert(tk.END, f"[!] {exc}\n", "err")
                return
            except IdaUnavailable as exc:
                decode_text.insert(tk.END, f"[!] {exc}\n", "err")
                return

            write_instrs(instrs)
            for msg in warnings:
                decode_text.insert(tk.END, f"[!] {msg}\n", "warn")

            state["pattern"] = pattern
            pattern_text.insert(tk.END, pattern)

        btn_frame = ttk.Frame(dlg, padding=10)
        btn_frame.pack(fill=tk.X)

        def new_bytes_string(name, pattern):
            return (
                name,
                f"{{{pattern}}}",
                True,
                False,
                False,
                False,
                False,
                False,
                False,
                False,
                False,
            )

        def do_insert():
            if state["blocks"]:
                base = len(self.strings)
                for idx, blk in enumerate(state["blocks"]):
                    self.strings.append(
                        new_bytes_string(f"$block_{base + idx}", blk["pattern"])
                    )
                self.condition_text.delete("1.0", tk.END)
                self.condition_text.insert(
                    "1.0", f"{state['threshold']} of ($block_*)"
                )
                self.on_condition_edit()
                dlg.destroy()
                self.sync_strings_listbox_and_select_last()
                return

            if not state["pattern"]:
                messagebox.showwarning(
                    "Nothing to insert",
                    "Decode some instruction bytes first.",
                    parent=dlg,
                )
                return
            self.strings.append(
                new_bytes_string(f"$pat_{len(self.strings) + 1}", state["pattern"])
            )
            dlg.destroy()
            self.sync_strings_listbox_and_select_last()

        ttk.Button(btn_frame, text="Decode", command=do_decode).pack(
            side=tk.LEFT, padx=4
        )
        ttk.Button(
            btn_frame,
            text="Insert as Pattern",
            style="Accent.TButton",
            command=do_insert,
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_frame, text="Cancel", command=dlg.destroy).pack(
            side=tk.LEFT, padx=4
        )

        for var in opt_vars.values():
            var.trace_add("write", lambda *_: do_decode())
        off_combo.bind("<<ComboboxSelected>>", do_decode)
        input_text.bind("<KeyRelease>", do_decode)

        switch_mode()
        input_text.focus_set()

        # exposed so the mode inputs can be driven programmatically in tests
        dlg.yarg_controls = {
            "mode": mode_var,
            "hex": input_text,
            "path": path_var,
            "loc_kind": loc_kind_var,
            "loc": loc_var,
            "size": size_var,
            "ida": ida_var,
            "flags": opt_vars,
            "offset_mode": offset_var,
            "decode": do_decode,
            "insert": do_insert,
            "state": state,
            "decode_text": decode_text,
            "pattern_text": pattern_text,
        }
        return dlg

    def sync_strings_listbox_and_select_last(self):
        self.strings_listbox.delete(0, tk.END)
        for item in self.strings:
            self.strings_listbox.insert(tk.END, f"{item[0]} = {item[1][:30]}...")
        idx = len(self.strings) - 1
        self.strings_listbox.select_clear(0, tk.END)
        self.strings_listbox.select_set(idx)
        self.on_string_select(None)

        string_names = [s[0] for s in self.strings]
        for config in self.bp_configs:
            config["target_combo"]["values"] = string_names + [
                "ep",
                "zero",
                "kernel32:VirtualAlloc",
            ]
            if config["action"].get() == "dump":
                config["param_combo"]["values"] = REGISTERS + string_names

        self.trigger_update()

    def delete_string(self):
        selection = self.strings_listbox.curselection()
        if selection:
            idx = selection[0]
            del self.strings[idx]
            self.strings_listbox.delete(idx)

            if self.strings:
                new_idx = max(0, idx - 1)
                self.strings_listbox.select_set(new_idx)
                self.on_string_select(None)
            else:
                self.selected_string_idx = 0
                self.str_name_var.set("")
                self.str_text_var.set("")
                self.set_bytes_text_state(tk.NORMAL)
                self.str_bytes_text.delete("1.0", tk.END)
                self.set_bytes_text_state(tk.DISABLED)
                self.str_ascii_var.set(False)
                self.str_wide_var.set(False)
                self.str_nocase_var.set(False)
                self.str_fullword_var.set(False)
                self.str_private_var.set(False)
                self.str_xor_var.set(False)
                self.str_base64_var.set(False)
                self.str_base64wide_var.set(False)
                self.ascii_cb.configure(state=tk.DISABLED)
                self.wide_cb.configure(state=tk.DISABLED)
                self.nocase_cb.configure(state=tk.DISABLED)
                self.fullword_cb.configure(state=tk.DISABLED)
                self.private_cb.configure(state=tk.DISABLED)
                self.xor_cb.configure(state=tk.DISABLED)
                self.base64_cb.configure(state=tk.DISABLED)
                self.base64wide_cb.configure(state=tk.DISABLED)

            string_names = [s[0] for s in self.strings]
            for config in self.bp_configs:
                config["target_combo"]["values"] = string_names + [
                    "ep",
                    "zero",
                    "kernel32:VirtualAlloc",
                ]
                if config["action"].get() == "dump":
                    config["param_combo"]["values"] = REGISTERS + string_names

            self.trigger_update()

    def move_string_up(self):
        selection = self.strings_listbox.curselection()
        if not selection:
            return
        idx = selection[0]
        if idx == 0:
            return

        self.strings[idx], self.strings[idx - 1] = (
            self.strings[idx - 1],
            self.strings[idx],
        )
        self.sync_strings_after_reorder(idx - 1)

    def move_string_down(self):
        selection = self.strings_listbox.curselection()
        if not selection:
            return
        idx = selection[0]
        if idx >= len(self.strings) - 1:
            return

        self.strings[idx], self.strings[idx + 1] = (
            self.strings[idx + 1],
            self.strings[idx],
        )
        self.sync_strings_after_reorder(idx + 1)

    def sync_strings_after_reorder(self, target_idx):
        self.strings_listbox.delete(0, tk.END)
        for item in self.strings:
            self.strings_listbox.insert(tk.END, f"{item[0]} = {item[1][:30]}...")

        self.strings_listbox.select_clear(0, tk.END)
        self.strings_listbox.select_set(target_idx)
        self.strings_listbox.see(target_idx)
        self.selected_string_idx = target_idx

        self.on_string_select(None)

        string_names = [s[0] for s in self.strings]
        for config in self.bp_configs:
            config["target_combo"]["values"] = string_names + [
                "ep",
                "zero",
                "kernel32:VirtualAlloc",
            ]
            if config["action"].get() == "dump":
                config["param_combo"]["values"] = REGISTERS + string_names

        self.trigger_update()

    # ---------------------------------------------------------------------------
    # Byte Click & Grid Explorer
    # ---------------------------------------------------------------------------
    def on_byte_click(self, offset):
        if not self.strings or self.selected_string_idx >= len(self.strings):
            return

        # Target currently active tab in notebook
        try:
            selection_idx = self.notebook.index("current")
        except Exception:
            return

        if selection_idx < 0 or selection_idx >= 4:
            return

        selected_item = self.strings[self.selected_string_idx]
        is_bytes = selected_item[2]
        if not is_bytes:
            return

        selected_str_name = selected_item[0]

        cfg = self.bp_configs[selection_idx]

        # Check if the parameter combobox/entry has focus
        focused = self.focus_get()
        is_param_focused = False
        if focused:
            if focused == cfg["param_combo"] or str(focused).startswith(
                str(cfg["param_combo"])
            ):
                is_param_focused = True

        # A variable gap forces the stable coordinate for this byte; elsewhere the
        # user's start/end toggle is honoured.
        mode = self._explorer_schemes.get(offset) or cfg["offset_type"].get()

        if cfg["action"].get() == "dump" and is_param_focused:
            if mode == "start":
                param_val = f"{selected_str_name}+{offset}"
            else:
                delta = offset - self.parsed_total_len + 1
                sign = "+" if delta >= 0 else ""
                param_val = f"{selected_str_name}*{sign}{delta}"
            cfg["action_param"].set(param_val)
        else:
            cfg["target"].set(selected_str_name)
            # Keep the type toggle in sync with the coordinate actually emitted,
            # otherwise a gap-forced end offset would be written as start-relative.
            cfg["offset_type"].set(mode)
            if mode == "start":
                cfg["offset"].set(str(offset))
            else:
                delta = offset - self.parsed_total_len + 1
                if delta >= 0:
                    cfg["offset"].set(f"+{delta}")
                else:
                    cfg["offset"].set(str(delta))
            cfg["enabled"].set(True)

        self.trigger_update()

    def clear_byte_explorer(self):
        for w in self.grid_frame.winfo_children():
            w.destroy()
        self._explorer_rows = []
        self._explorer_message = None

    def show_explorer_message(self, text, colour):
        self.clear_byte_explorer()
        self._explorer_message = ttk.Label(
            self.grid_frame,
            text=text,
            foreground=colour,
            font=("Segoe UI", 10, "italic"),
        )
        self._explorer_message.pack(pady=20, padx=10)

    def render_explorer_rows(self, rows, specs_by_off):
        """Render the disassembly listing, reusing row frames and byte buttons.

        Each row is one instruction (or a gap / undecodable run): an address
        gutter, the instruction's bytes as clickable cells, then the mnemonic.
        Widgets are pooled because recreating them on every refresh was costly.
        """
        if self._explorer_message is not None:
            self._explorer_message.destroy()
            self._explorer_message = None

        pool = self._explorer_rows

        while len(pool) > len(rows):
            pool.pop()["frame"].destroy()

        while len(pool) < len(rows):
            rf = tk.Frame(self.grid_frame, bg=BG_INPUT)
            rf.bind("<MouseWheel>", self.on_main_mouse_wheel)
            gutter = tk.Label(
                rf, bg=BG_INPUT, fg=FG_SECONDARY, font=("Consolas", 8), width=5, anchor="e"
            )
            disasm = tk.Text(
                rf,
                height=1,
                bd=0,
                highlightthickness=0,
                bg=BG_INPUT,
                font=("Consolas", 9),
                wrap="none",
                padx=0,
                pady=0,
                cursor="arrow",
                takefocus=0,
            )
            for tag, color in DISASM_TAG_COLORS.items():
                disasm.tag_configure(tag, foreground=color)
            disasm.bind("<MouseWheel>", self.on_main_mouse_wheel)
            pool.append({"frame": rf, "gutter": gutter, "cells": [], "disasm": disasm})

        # Instruction ('insn'/'db') rows are padded to a common column count with
        # blank, uniform-width cells so every mnemonic starts at the same x.
        # 'gap' rows are aligned too: with no offsets they render as a blank byte
        # field, so the gap note sits in the mnemonic column instead of spilling
        # across the byte cells.
        aligned_kinds = ("insn", "db", "gap")
        cell_w = 4
        maxcols = max(
            (len(r["offsets"]) for r in rows if r["kind"] in aligned_kinds),
            default=1,
        )

        for ridx, (row, bundle) in enumerate(zip(rows, pool)):
            bundle["frame"].grid(row=ridx, column=0, sticky="w", pady=1)
            bundle["gutter"].configure(text=row["gutter"])
            bundle["gutter"].grid(row=0, column=0, padx=(2, 6))

            offs = row["offsets"]
            aligned = row["kind"] in aligned_kinds
            ncols = maxcols if aligned else len(offs)

            cells = bundle["cells"]
            while len(cells) > ncols:
                cells.pop()[0].destroy()
            while len(cells) < ncols:
                btn = tk.Button(
                    bundle["frame"],
                    height=1,
                    relief="solid",
                    bd=1,
                    font=("Consolas", 9),
                    padx=1,
                    pady=0,
                )
                btn.bind("<MouseWheel>", self.on_main_mouse_wheel)
                cells.append((btn, ToolTip(btn, "")))

            for cidx in range(ncols):
                btn, tip = cells[cidx]
                if cidx < len(offs):
                    off = offs[cidx]
                    spec = specs_by_off[off]
                    btn.configure(
                        text=spec["label"],
                        width=cell_w,
                        relief="solid",
                        state="normal",
                        bg=spec["bg"],
                        fg=spec["fg"],
                        activebackground=spec["active_bg"],
                        activeforeground=spec["active_fg"],
                        command=lambda o=off: self.on_byte_click(o),
                    )
                    tip.text = spec["tip"]
                else:
                    # Padding cell keeps the mnemonic column aligned.
                    btn.configure(
                        text="",
                        width=cell_w,
                        relief="flat",
                        state="disabled",
                        bg=BG_INPUT,
                        command="",
                    )
                    tip.text = ""
                btn.grid(row=0, column=1 + cidx, padx=1)

            disasm = bundle["disasm"]
            disasm.configure(state="normal")
            disasm.delete("1.0", "end")
            width = 0
            for text, tag in row["segments"]:
                disasm.insert("end", text, tag)
                width += len(text)
            disasm.configure(width=max(1, width), state="disabled")
            disasm.grid(row=0, column=1 + ncols, padx=(10, 4))

    def rebuild_byte_explorer(self):
        if not self.strings or self.selected_string_idx >= len(self.strings):
            self.clear_byte_explorer()
            return

        item = self.strings[self.selected_string_idx]
        is_bytes = (
            item[2]
            if len(item) == 5
            else (item[1].strip().startswith("{") and item[1].strip().endswith("}"))
        )

        if not is_bytes:
            self.show_explorer_message(
                "Interactive Byte Explorer is only available for Byte/Hex Patterns.",
                FG_SECONDARY,
            )
            return

        current_val = item[1]

        try:
            tokens, total_len = parse_yara_hex(current_val)
            self.parsed_tokens = tokens
            self.parsed_total_len = total_len
        except Exception as exc:
            self.show_explorer_message(f"Error parsing hex: {exc}", ACCENT_ERROR)
            return

        # Target currently active tab in notebook to find offsets
        try:
            selection_idx = self.notebook.index("current")
        except Exception:
            selection_idx = -1

        target_offset_match = None
        dump_offset_match = None
        selected_str_name = item[0]

        if 0 <= selection_idx < 4:
            cfg = self.bp_configs[selection_idx]

            def safe_int(s):
                try:
                    return int(s.strip().lstrip("+"), 0)
                except ValueError:
                    return None

            # 1. Breakpoint Target offset calculation
            if cfg["target"].get().strip() == selected_str_name:
                off_str = cfg["offset"].get().strip()
                if off_str:
                    parsed_val = safe_int(off_str)
                    if parsed_val is not None:
                        mode = cfg["offset_type"].get()
                        if mode == "start":
                            target_offset_match = parsed_val
                        else:
                            target_offset_match = total_len - 1 + parsed_val

            # 2. Dump Target parameter offset calculation
            if cfg["action"].get().strip() == "dump":
                param_val = cfg["action_param"].get().strip()
                import re

                m = re.match(r"^(\$[a-zA-Z0-9_]+)(?:\*?([\+\-].*))?$", param_val)
                if m:
                    param_name = m.group(1)
                    if param_name == selected_str_name:
                        offset_part = m.group(2)
                        if not offset_part:
                            parsed_val = 0
                        else:
                            parsed_val = safe_int(offset_part)

                        if parsed_val is not None:
                            if "*" in param_val:
                                dump_offset_match = total_len - 1 + parsed_val
                            else:
                                dump_offset_match = parsed_val

        # If the last sample scan matched this pattern, show what its wildcards
        # actually resolved to instead of the pattern token.
        match_bytes = None
        scan_hits = self.match_data.get(item[0])
        if scan_hits and len(scan_hits[0][1]) == total_len:
            match_bytes = scan_hits[0][1]

        specs_by_off = {}

        for tok in tokens:
            size = tok["size"]
            for i in range(size):
                byte_offset = tok["start_offset"] + i
                label_txt = tok["label"]
                if size > 1:
                    # Gap bytes are unknown placeholders; concrete multi-byte
                    # tokens keep their per-byte hex.
                    label_txt = "??" if tok["is_wildcard"] else f"{tok['label']}[{i}]"

                resolved = None
                if match_bytes is not None and tok["is_wildcard"]:
                    resolved = match_bytes[byte_offset]
                    label_txt = f"{resolved:02X}"

                # Color highlighting logic
                is_target = (
                    target_offset_match is not None
                    and byte_offset == target_offset_match
                )
                is_dump = (
                    dump_offset_match is not None and byte_offset == dump_offset_match
                )

                cell_bg = BG_CARD
                cell_fg = ACCENT_RED if tok["is_wildcard"] else FG_PRIMARY
                active_bg = ACCENT_RED
                active_fg = BG_MAIN

                if is_target and is_dump:
                    cell_bg = "#6d28d9"  # Purple
                    cell_fg = "#ffffff"
                    active_bg = "#8b5cf6"
                    active_fg = "#ffffff"
                elif is_target:
                    cell_bg = "#0f766e"  # Teal
                    cell_fg = "#ffffff"
                    active_bg = "#14b8a6"
                    active_fg = "#ffffff"
                elif is_dump:
                    cell_bg = "#1d4ed8"  # Blue
                    cell_fg = "#ffffff"
                    active_bg = "#3b82f6"
                    active_fg = "#ffffff"
                elif resolved is not None:
                    cell_bg = "#78350f"  # Amber - wildcard resolved by a scan
                    cell_fg = "#fde68a"
                    active_bg = "#b45309"
                    active_fg = "#ffffff"

                tip = (
                    f"Byte Offset: {byte_offset}\n"
                    f"End-relative (Offset from *): {byte_offset - total_len + 1}"
                )
                if resolved is not None:
                    tip += f"\nPattern: {tok['label']}\nResolved by scan to: {resolved:02X}"

                specs_by_off[byte_offset] = {
                    "label": label_txt,
                    "bg": cell_bg,
                    "fg": cell_fg,
                    "active_bg": active_bg,
                    "active_fg": active_fg,
                    "tip": tip,
                }

        rows = disassemble_pattern(
            tokens, total_len, match_bytes, self.explorer_x64.get()
        )
        if rows is None:
            self.show_explorer_message(
                "Assembly view requires the 'capstone' package (pip install capstone).",
                ACCENT_ERROR,
            )
            return

        # Around a variable gap the byte's stable coordinate is fixed by its row:
        # 'start' before the gap, 'end' after. Clicks use it instead of the toggle.
        # Without a gap both coordinates are valid, so leave the toggle in charge.
        has_gap = any(row["kind"] == "gap" for row in rows)
        self._explorer_schemes = (
            {
                off: row["scheme"]
                for row in rows
                if row.get("scheme")
                for off in row["offsets"]
            }
            if has_gap
            else {}
        )
        for off, sch in self._explorer_schemes.items():
            if off not in specs_by_off:
                continue
            if sch == "start":
                specs_by_off[off]["tip"] += (
                    "\nBinds start-relative ($+off); a variable gap follows, so "
                    "end-relative is unstable here."
                )
            else:
                specs_by_off[off]["tip"] += (
                    "\nBinds end-relative ($*); a variable gap precedes, so the "
                    "absolute offset above is only an upper bound."
                )

        self.render_explorer_rows(rows, specs_by_off)

    # ---------------------------------------------------------------------------
    # Live Preview Generator (All Rules)
    # ---------------------------------------------------------------------------
    def generate_single_rule_options(self, rule):
        """Helper to generate options string for a single offline rule dict."""
        parts = []
        opts = rule["global_options"]

        any_bp = any(bp["enabled"] for bp in rule["breakpoints"])

        is_clear_non_default = opts.get("clear", False)
        is_count_non_default = opts.get("count", "0").strip() not in ("", "0")
        is_limit_non_default = opts.get("dump-limit", "10").strip() not in ("", "10")
        is_sysbpmode_non_default = opts.get("sysbpmode", "").strip() != ""
        is_softbpmode_non_default = opts.get("softbpmode", "").strip() != ""
        is_dumpsize_non_default = opts.get("dumpsize", "").strip() != ""
        is_other_non_default = (
            opts.get("log-exceptions", False)
            or opts.get("no-stealth", False)
            or opts.get("force-sleepskip", False)
            or opts.get("full-logs", False)
            or opts.get("ntdll-protect", False)
            or opts.get("hook-protect", False)
            or opts.get("exclude-apis", "").strip()
            or opts.get("include-apis", "").strip()
            or is_dumpsize_non_default
            or any(opts.get(k, False) for k in EXTRA_BOOL_KEYS)
            or any(opts.get(k, "").strip() for k in EXTRA_ENTRY_KEYS)
        )

        if (
            not any_bp
            and not is_clear_non_default
            and not is_count_non_default
            and not is_limit_non_default
            and not is_other_non_default
            and not is_sysbpmode_non_default
            and not is_softbpmode_non_default
        ):
            return ""

        if opts.get("clear", False):
            parts.append("clear")

        count_val = opts.get("count", "0").strip()
        if count_val:
            parts.append(f"count={count_val}")

        limit_val = opts.get("dump-limit", "10").strip()
        if limit_val and limit_val != "10":
            parts.append(f"dump-limit={limit_val}")

        if opts.get("log-exceptions", False):
            parts.append("log-exceptions=1")
        if opts.get("no-stealth", False):
            parts.append("no-stealth=1")
        if opts.get("force-sleepskip", False):
            parts.append("force-sleepskip=1")
        if opts.get("full-logs", False):
            parts.append("full-logs=1")
        if opts.get("ntdll-protect", False):
            parts.append("ntdll-protect=1")
        if opts.get("hook-protect", False):
            parts.append("hook-protect=1")

        sysbpmode_val = opts.get("sysbpmode", "").strip()
        if sysbpmode_val:
            parts.append(f"sysbpmode={sysbpmode_val}")

        softbpmode_val = opts.get("softbpmode", "").strip()
        if softbpmode_val:
            parts.append(f"softbpmode={softbpmode_val}")

        dumpsize_val = opts.get("dumpsize", "").strip()
        if dumpsize_val:
            parts.append(f"dumpsize={dumpsize_val}")

        exc_apis = opts.get("exclude-apis", "").strip()
        if exc_apis:
            parts.append(f"exclude-apis={exc_apis}")
        inc_apis = opts.get("include-apis", "").strip()
        if inc_apis:
            parts.append(f"include-apis={inc_apis}")

        for key in EXTRA_BOOL_KEYS:
            if opts.get(key, False):
                parts.append(f"{key}=1")
        for key in EXTRA_ENTRY_KEYS:
            extra_val = opts.get(key, "").strip()
            if extra_val:
                parts.append(f"{key}={extra_val}")

        # Partition slots into standard (bp/br), syscall (sysbp), and softbp (bp)
        sysbp_targets = []
        softbp_targets = []
        softbp_actions = []

        for i, bp in enumerate(rule["breakpoints"]):
            if not bp["enabled"]:
                continue

            bp_type = bp.get("bp_type", "bp")
            target = bp["target"].strip()
            off_mode = bp["offset_type"]
            off_val = bp["offset"].strip()

            # Format breakpoint target with offset
            bp_target = target
            if off_val and off_val != "0":
                sign = ""
                if not off_val.startswith("+") and not off_val.startswith("-"):
                    sign = "+"

                if off_mode == "end":
                    bp_target = f"{target}*{sign}{off_val}"
                else:
                    bp_target = f"{target}{sign}{off_val}"
            else:
                if off_mode == "end":
                    bp_target = f"{target}*"
                else:
                    bp_target = target

            if bp_type == "sysbp":
                sysbp_targets.append(bp_target)
            elif bp_type == "softbp":
                softbp_targets.append(bp_target)
                action = bp["action"].strip()
                action_param = bp.get("action_param", "").strip()
                formatted_action = action
                if action in ACTIONS_WITH_PARAM and action_param:
                    formatted_action = f"{action}:{action_param}"
                if formatted_action:
                    softbp_actions.append(formatted_action)
                else:
                    softbp_actions.append("")
            else:
                action = bp["action"].strip()
                action_param = bp.get("action_param", "").strip()
                hc = bp["hc"].strip()

                parts.append(f"{bp_type}{i}={bp_target}")

                formatted_action = action
                if action in ACTIONS_WITH_PARAM and action_param:
                    formatted_action = f"{action}:{action_param}"

                if formatted_action:
                    parts.append(f"action{i}={formatted_action}")
                if hc:
                    parts.append(f"hc{i}={hc}")

                if bp.get("bpva", False):
                    parts.append(f"bpva{i}=1")
                for opt_key in BP_INDEXED_ENTRY_KEYS:
                    opt_val = bp.get(opt_key, "").strip()
                    if opt_val:
                        parts.append(f"{opt_key}{i}={opt_val}")

        # Combined syscall breakpoint output
        if sysbp_targets:
            parts.append(f"sysbp={':'.join(sysbp_targets)}")

        # Combined softbp output
        if softbp_targets:
            parts.append(f"bp={':'.join(softbp_targets)}")
            while softbp_actions and not softbp_actions[-1]:
                softbp_actions.pop()
            if softbp_actions:
                parts.append(f"action={'|'.join(softbp_actions)}")

        return ",".join(parts)

    def update_yara_preview(self):
        self.save_current_rule_state()
        rules_out = []

        for rule in self.rules:
            opts_str = self.generate_single_rule_options(rule)

            lines = []
            lines.append(f"rule {rule['name']}")
            lines.append("{")

            meta_lines = []
            if rule["author"]:
                meta_lines.append(f'        author = "{rule["author"]}"')
            if rule["description"]:
                meta_lines.append(f'        description = "{rule["description"]}"')
            if opts_str:
                meta_lines.append(f'        cape_options = "{opts_str}"')
            if rule["hash"]:
                meta_lines.append(f'        hash = "{rule["hash"]}"')

            if meta_lines:
                lines.append("    meta:")
                lines.extend(meta_lines)

            if rule["strings"]:
                lines.append("    strings:")
                for item in rule["strings"]:
                    if len(item) >= 11:
                        (
                            name,
                            val,
                            is_bytes,
                            ascii_val,
                            wide_val,
                            nocase_val,
                            fullword_val,
                            private_val,
                            xor_val,
                            base64_val,
                            base64wide_val,
                        ) = item[:11]
                    elif len(item) == 8:
                        (
                            name,
                            val,
                            is_bytes,
                            ascii_val,
                            wide_val,
                            nocase_val,
                            fullword_val,
                            private_val,
                        ) = item
                        xor_val, base64_val, base64wide_val = False, False, False
                    elif len(item) == 5:
                        name, val, is_bytes, ascii_val, wide_val = item
                        nocase_val, fullword_val, private_val = False, False, False
                        xor_val, base64_val, base64wide_val = False, False, False
                    elif len(item) == 4:
                        name, val, ascii_val, wide_val = item
                        is_bytes = val.strip().startswith("{") and val.strip().endswith(
                            "}"
                        )
                        nocase_val, fullword_val, private_val = False, False, False
                        xor_val, base64_val, base64wide_val = False, False, False
                    else:
                        name, val = item
                        is_bytes = val.strip().startswith("{") and val.strip().endswith(
                            "}"
                        )
                        ascii_val, wide_val = False, False
                        nocase_val, fullword_val, private_val = False, False, False
                        xor_val, base64_val, base64wide_val = False, False, False

                    clean_val = val.strip()
                    formatted_val = val
                    if is_bytes:
                        if not clean_val.startswith("{"):
                            formatted_val = f"{{{clean_val}}}"
                        else:
                            formatted_val = clean_val
                    else:
                        if not (clean_val.startswith('"') and clean_val.endswith('"')):
                            formatted_val = f'"{clean_val}"'
                        else:
                            formatted_val = clean_val

                        modifiers = []
                        if ascii_val:
                            modifiers.append("ascii")
                        if wide_val:
                            modifiers.append("wide")
                        if nocase_val:
                            modifiers.append("nocase")
                        if fullword_val:
                            modifiers.append("fullword")
                        if private_val:
                            modifiers.append("private")
                        if xor_val:
                            modifiers.append("xor")
                        if base64_val:
                            modifiers.append("base64")
                        if base64wide_val:
                            modifiers.append("base64wide")
                        if modifiers:
                            formatted_val = f"{formatted_val} {' '.join(modifiers)}"

                    lines.append(f"        {name} = {formatted_val}")

            lines.append("    condition:")
            cond = rule.get("condition", "").strip()
            if cond:
                for cond_line in cond.splitlines():
                    lines.append(f"        {cond_line}")
            else:
                if rule["strings"]:
                    lines.append("        all of them")
                else:
                    lines.append("        uint16(0) == 0x5A4D")
            lines.append("}")

            rules_out.append("\n".join(lines))

        final_doc = "\n\n".join(rules_out)

        self.preview_text.delete("1.0", tk.END)
        self.preview_text.insert("1.0", final_doc)
        self.update_line_numbers()

    # ---------------------------------------------------------------------------
    # Intelligence and Validation Engine
    # ---------------------------------------------------------------------------
    def run_validation(self):
        warnings = []

        if not self.rules:
            return

        rule = self.rules[self.selected_rule_idx]

        # Compile and validate YARA syntax using yara-python
        try:
            import yara
        except ImportError:
            yara = None
            warnings.append(
                "[!] yara-python not installed - rule syntax is not being validated."
            )

        if yara is not None:
            # Compiling is the most expensive check here, so only redo it when the
            # document text has actually changed.
            source = self.preview_text.get("1.0", tk.END)
            if source != self._last_validated_source:
                self._last_validated_source = source
                self._last_compile_warnings = []
                try:
                    yara.compile(source=source)
                except yara.SyntaxError as e:
                    self._last_compile_warnings.append(f"[!] YARA Syntax Error: {e}")
                except Exception as e:
                    self._last_compile_warnings.append(f"[!] YARA Compiler Error: {e}")
            warnings.extend(self._last_compile_warnings)

        for dropped in rule.get("dropped_breakpoints", []):
            warnings.append(
                f"[!] Error: Imported breakpoint '{dropped}' was dropped - only 4 breakpoint slots exist."
            )

        # Check 'clear' option across rules
        if self.selected_rule_idx == 0:
            if not rule["global_options"].get("clear", False):
                warnings.append(
                    "[!] Suggestion: Consider enabling 'clear' in the first rule to prevent prior loop cascades."
                )
        else:
            if rule["global_options"].get("clear", False):
                warnings.append(
                    f"[!] Warning: 'clear' is enabled in this rule, which will clear breakpoints from preceding rules."
                )

        # Check global options duplicate/overwrite conflicts
        global_keys = [
            "count",
            "dump-limit",
            "exclude-apis",
            "include-apis",
            "sysbpmode",
            "softbpmode",
            "dumpsize",
        ]
        for key in global_keys:
            opts = rule["global_options"]
            val = opts.get(key, "").strip()
            is_set = False
            if key == "count":
                is_set = val not in ("", "0")
            elif key == "dump-limit":
                is_set = val not in ("", "10")
            else:
                is_set = val != ""

            if is_set and self.selected_rule_idx > 0:
                for p_idx in range(self.selected_rule_idx):
                    p_rule = self.rules[p_idx]
                    p_opts = p_rule["global_options"]
                    p_val = p_opts.get(key, "").strip()
                    p_is_set = False
                    if key == "count":
                        p_is_set = p_val not in ("", "0")
                    elif key == "dump-limit":
                        p_is_set = p_val not in ("", "10")
                    else:
                        p_is_set = p_val != ""

                    if p_is_set:
                        warnings.append(
                            f"[!] Warning: Global option '{key}' is defined in this rule, but it was already defined in a preceding rule '{p_rule['name']}'. Subsequent rules will overwrite global options."
                        )
                        break

        any_bp_enabled = False
        dump_actions = []

        # Collect dumpsize registers across all rules in the document
        global_dumpsize_registers = set()
        has_global_numeric_dumpsize = False

        def is_numeric(s):
            s = s.strip()
            if not s:
                return False
            try:
                int(s, 0)
                return True
            except ValueError:
                return False

        for r in self.rules:
            # Check global options dumpsize
            g_ds = r["global_options"].get("dumpsize", "").strip()
            if g_ds:
                if is_numeric(g_ds):
                    has_global_numeric_dumpsize = True
                else:
                    global_dumpsize_registers.add(g_ds)

            # Check breakpoint action dumpsize
            for bp in r["breakpoints"]:
                if bp["enabled"] and bp.get("bp_type", "bp") != "sysbp":
                    action = bp["action"].strip()
                    action_param = bp.get("action_param", "").strip()
                    if action == "dumpsize" and action_param:
                        if is_numeric(action_param):
                            has_global_numeric_dumpsize = True
                        else:
                            global_dumpsize_registers.add(action_param)

        defined_strings = {s[0] for s in rule["strings"]}

        for i, bp in enumerate(rule["breakpoints"]):
            if not bp["enabled"]:
                continue
            any_bp_enabled = True

            target = bp["target"].strip()
            bp_type = bp.get("bp_type", "bp")

            if target.startswith("$") and target not in defined_strings:
                warnings.append(
                    f"[!] Warning (bp{i} - {bp_type}): Target string '{target}' is not defined in the active strings list."
                )

            if bp_type == "br" and i > 1:
                warnings.append(
                    f"[!] Error (bp{i}): capemon only parses br0 and br1, so 'br{i}' will be silently ignored. Use a lower slot or type 'bp'."
                )

            if bp.get("bpva", False) and target.startswith("$"):
                warnings.append(
                    f"[!] Warning (bp{i}): bpva{i} treats the target as a virtual address, but '{target}' is a YARA string pattern."
                )

            if i == 0 and rule["global_options"].get("step-out", "").strip():
                warnings.append(
                    "[!] Warning: 'step-out' is set and breakpoint 0 is enabled - capemon writes step-out into bp0, so they will conflict."
                )

            if bp_type != "sysbp":
                action = bp["action"].strip()
                action_param = bp.get("action_param", "").strip()
                hc = bp["hc"].strip()

                if action == "dump":
                    dump_actions.append((f"bp{i}", action_param))

                if not hc:
                    warnings.append(
                        f"[!] Warning (bp{i}): Hit count is empty. Breakpoint will fire indefinitely."
                    )

        if dump_actions:
            import re

            for bp_name, reg in dump_actions:
                if reg.startswith("$"):
                    m = re.match(r"^(\$[a-zA-Z0-9_]+)", reg)
                    base_pat = m.group(1) if m else reg
                    if base_pat not in defined_strings:
                        warnings.append(
                            f"[!] Warning ({bp_name}): Dump target pattern '{base_pat}' is not defined in the active strings list."
                        )
                    if (
                        not has_global_numeric_dumpsize
                        and not global_dumpsize_registers
                    ):
                        warnings.append(
                            f"[!] Warning ({bp_name}): Action is 'dump' on pattern '{reg}', but no dumpsize is configured in the document."
                        )
                else:
                    if (
                        not has_global_numeric_dumpsize
                        and reg not in global_dumpsize_registers
                    ):
                        warnings.append(
                            f"[!] Warning ({bp_name}): Action is 'dump' on register '{reg}', but no rule in the document executes 'dumpsize' for '{reg}'."
                        )

        for item in rule["strings"]:
            name = item[0]
            val = item[1]
            if len(item) == 5:
                is_bytes = item[2]
            else:
                is_bytes = val.strip().startswith("{") and val.strip().endswith("}")

            if is_bytes:
                clean_val = val.strip()
                if clean_val.startswith("{"):
                    clean_val = clean_val[1:]
                if clean_val.endswith("}"):
                    clean_val = clean_val[:-1]
                clean_val = clean_val.strip()

                tokens = [t.strip() for t in clean_val.split() if t.strip()]
                if tokens:
                    first = tokens[0]
                    last = tokens[-1]
                    if first.startswith("["):
                        warnings.append(
                            f"[!] Warning: YARA pattern '{name}' starts with jump '{first}'. YARA will reject this."
                        )
                    if last == "??" or last.startswith("[") or "?" in last:
                        warnings.append(
                            f"[!] Warning: YARA pattern '{name}' ends with wildcard or jump '{last}'. YARA will reject this."
                        )
            else:
                if not val.strip():
                    warnings.append(f"[!] Warning: YARA string '{name}' is empty.")

        # YARA Condition Validation
        def check_balanced(s):
            stack = []
            mapping = {")": "(", "}": "{", "]": "["}
            for idx, char in enumerate(s):
                if char in "({[":
                    stack.append((char, idx))
                elif char in ")}]":
                    if not stack or stack[-1][0] != mapping[char]:
                        return False, f"Mismatched closing '{char}' at position {idx}"
                    stack.pop()
            if stack:
                char, idx = stack[-1]
                return False, f"Unclosed '{char}' at position {idx}"
            return True, ""

        condition = rule.get("condition", "").strip()
        if not condition:
            warnings.append("[!] Error (Condition): YARA rule condition is empty.")
        else:
            balanced, balanced_msg = check_balanced(condition)
            if not balanced:
                warnings.append(f"[!] Warning (Condition): {balanced_msg}")

            import re

            # Find all string identifiers referenced in the condition
            id_matches = re.findall(r"([$#@!][a-zA-Z0-9_]+\*?)", condition)

            referenced_strings = set()
            contains_them = re.search(r"\bthem\b", condition, re.IGNORECASE) is not None

            for match in id_matches:
                base = match[1:]  # strip $, #, @, !
                if base.endswith("*"):
                    prefix = "$" + base[:-1]
                    matched_any = False
                    for ds in defined_strings:
                        if ds.startswith(prefix):
                            referenced_strings.add(ds)
                            matched_any = True
                    if not matched_any:
                        warnings.append(
                            f"[!] Warning (Condition): Wildcard '{match}' matches no strings defined in the rule."
                        )
                else:
                    full_name = "$" + base
                    if full_name in defined_strings:
                        referenced_strings.add(full_name)
                    else:
                        warnings.append(
                            f"[!] Warning (Condition): String identifier '{match}' is used but not defined in the rule's strings."
                        )

            if contains_them:
                referenced_strings.update(defined_strings)

            # Check if all defined strings are referenced in condition
            required_strings = {
                name for name in defined_strings if not name.startswith("$_")
            }
            unref_strings = required_strings - referenced_strings
            if unref_strings:
                for u_str in sorted(unref_strings):
                    warnings.append(
                        f"[!] Warning (Condition): Defined string '{u_str}' is not referenced in the condition."
                    )

        self.warning_text.config(state=tk.NORMAL)
        self.warning_text.delete("1.0", tk.END)

        if self._session_notice:
            self.warning_text.insert(tk.END, self._session_notice + "\n")

        if not any_bp_enabled:
            self.warning_text.insert(
                tk.END,
                "[*] Info: No debugger breakpoints are currently active in this rule.\n",
            )

        if warnings:
            self.warning_text.insert(tk.END, "\n".join(warnings) + "\n")
        elif any_bp_enabled:
            self.warning_text.insert(
                tk.END,
                "[+] Validation OK: No critical configuration issues detected!\n",
            )

        self.warning_text.config(state=tk.DISABLED)

    # ---------------------------------------------------------------------------
    # Clipboard & File Exporters
    # ---------------------------------------------------------------------------
    def on_preview_key(self, event):
        """The preview is regenerated from the rule state on every change, so typed
        edits would silently vanish. Block them, but keep Ctrl combos (copy, and the
        paste-to-import handler) and cursor navigation working."""
        if event.state & 0x0004:
            return None
        if event.keysym in PREVIEW_NAV_KEYS:
            return None
        return "break"

    def on_preview_paste(self, event=None):
        try:
            pasted_text = self.clipboard_get()
        except Exception as exc:
            messagebox.showerror(
                "Clipboard Error", f"Failed to retrieve text from clipboard:\n{exc}"
            )
            return "break"

        if not pasted_text.strip():
            return "break"

        try:
            loaded_rules = import_yara_file(pasted_text)
        except Exception as exc:
            messagebox.showerror(
                "Parse Error", f"Failed to parse pasted YARA rules:\n{exc}"
            )
            return "break"

        if not loaded_rules:
            messagebox.showwarning(
                "Load YARA Rules", "No valid YARA rules found in the pasted content."
            )
            return "break"

        ans = messagebox.askyesnocancel(
            "Import Pasted YARA Rules",
            f"Found {len(loaded_rules)} valid YARA rule(s) in clipboard.\n\n"
            "Do you want to append these rules to the current list?\n"
            "- Click 'Yes' to Append\n"
            "- Click 'No' to Replace the current list\n"
            "- Click 'Cancel' to abort",
        )

        if ans is None:
            return "break"

        if ans:
            # Append
            self.save_current_rule_state()
            old_len = len(self.rules)
            self.rules.extend(loaded_rules)
            self.selected_rule_idx = old_len
        else:
            # Replace
            self.rules = loaded_rules
            self.selected_rule_idx = 0

        self.sync_rule_combobox()
        self.load_rule_state(self.selected_rule_idx)
        self.trigger_update()
        messagebox.showinfo(
            "Rules Loaded", f"Successfully imported {len(loaded_rules)} rule(s)!"
        )
        return "break"

    def scan_sample(self):
        """Run the current document against a file and report where it matched."""
        try:
            import yara
        except ImportError:
            messagebox.showerror(
                "Scan Sample",
                "yara-python is not installed, so rules cannot be scanned.",
            )
            return

        path = filedialog.askopenfilename(
            title="Select a sample to scan against this rule document",
            filetypes=[
                ("Executables", "*.exe;*.dll;*.sys;*.bin"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return

        self.flush_updates()

        try:
            compiled = yara.compile(source=self.preview_text.get("1.0", tk.END))
        except Exception as exc:
            messagebox.showerror(
                "Scan Sample", f"The rule document does not compile:\n\n{exc}"
            )
            return

        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as exc:
            messagebox.showerror("Scan Sample", f"Failed to read the sample:\n\n{exc}")
            return

        try:
            matches = compiled.match(data=data)
        except Exception as exc:
            messagebox.showerror("Scan Sample", f"Scan failed:\n\n{exc}")
            return

        try:
            pe = pe_utils.parse_pe(data)
        except pe_utils.PeError:
            pe = None

        self.match_data = {}

        lines = [f"Sample : {path}", f"Size   : {len(data)} bytes"]
        if pe:
            lines.append(
                f"Arch   : {'x64' if pe.is_64bit else 'x86'}    "
                f"ImageBase 0x{pe.image_base:X}    EntryPoint RVA 0x{pe.entry_point:X}"
            )
        else:
            lines.append("Arch   : not a PE - offsets reported as file offsets only")
        lines.append("")

        if not matches:
            lines.append(
                "[-] The document compiled successfully but NO rule matched this sample."
            )

        for match in matches:
            lines.append(f"[+] rule {match.rule} MATCHED")
            if not match.strings:
                lines.append("       (matched on condition alone - no string matches)")
            for sm in match.strings:
                for inst in sm.instances:
                    off = inst.offset
                    loc = f"file 0x{off:X}"
                    if pe:
                        rva = pe_utils.offset_to_rva(pe, off)
                        if rva is not None:
                            loc += f"  RVA 0x{rva:X}  VA 0x{pe.image_base + rva:X}"
                        sec = pe_utils.section_for_offset(pe, off)
                        if sec:
                            loc += f"  [{sec.name}]"
                    lines.append(
                        f"       {sm.identifier} @ {loc}  ({inst.matched_length} bytes)"
                    )
                    self.match_data.setdefault(sm.identifier, []).append(
                        (off, bytes(inst.matched_data))
                    )
            lines.append("")

        if self.match_data:
            lines.append(
                "Wildcard bytes resolved by the first match of each pattern are now shown "
                "in the Byte Offset Explorer."
            )

        self.show_scan_results("\n".join(lines))
        self.rebuild_byte_explorer()

    def show_scan_results(self, report):
        dlg = tk.Toplevel(self)
        dlg.title("Sample Scan Results")
        dlg.geometry("820x480")
        dlg.configure(bg=BG_MAIN)
        dlg.transient(self)

        text = tk.Text(
            dlg,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
            wrap=tk.NONE,
        )
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        text.tag_config("hit", foreground=ACCENT_GREEN)
        text.tag_config("miss", foreground=ACCENT_ORANGE)

        for line in report.splitlines():
            tag = "hit" if line.startswith("[+]") else "miss" if line.startswith("[-]") else None
            text.insert(tk.END, line + "\n", tag)
        text.config(state=tk.DISABLED)

        btns = ttk.Frame(dlg, padding=(10, 0, 10, 10))
        btns.pack(fill=tk.X)
        ttk.Button(
            btns,
            text="Copy Report",
            command=lambda: (self.clipboard_clear(), self.clipboard_append(report)),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(btns, text="Close", command=dlg.destroy).pack(side=tk.LEFT, padx=4)

    def copy_to_clipboard(self):
        self.flush_updates()
        text = self.preview_text.get("1.0", tk.END)
        self.clipboard_clear()
        self.clipboard_append(text)
        messagebox.showinfo(
            "Clipboard",
            "Complete YARA rules document copied to clipboard successfully!",
        )

    def save_to_file(self):
        self.flush_updates()
        rule_content = self.preview_text.get("1.0", tk.END)
        file_path = filedialog.asksaveasfilename(
            defaultextension=".yar",
            filetypes=[
                ("YARA Rules", "*.yar"),
                ("Text files", "*.txt"),
                ("All files", "*.*"),
            ],
            title="Save YARA Rules Document",
        )
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(rule_content)
                messagebox.showinfo(
                    "File Saved", f"Successfully saved to:\n{file_path}"
                )
            except Exception as exc:
                messagebox.showerror("Save Error", f"Failed to save file:\n{exc}")

    def load_from_file(self):
        file_path = filedialog.askopenfilename(
            defaultextension=".yar",
            filetypes=[
                ("YARA Rules", "*.yar"),
                ("Text files", "*.txt"),
                ("All files", "*.*"),
            ],
            title="Load YARA Rules Document",
        )
        if not file_path:
            return

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
        except Exception as exc:
            messagebox.showerror("Read Error", f"Failed to read file:\n{exc}")
            return

        try:
            loaded_rules = import_yara_file(content)
        except Exception as exc:
            messagebox.showerror("Parse Error", f"Failed to parse YARA file:\n{exc}")
            return

        if not loaded_rules:
            messagebox.showwarning(
                "Load YARA Rules", "No valid YARA rules found in the selected file."
            )
            return

        ans = messagebox.askyesnocancel(
            "Load YARA Rules",
            "Do you want to append the loaded rules to the current list?\n\n"
            "- Click 'Yes' to Append\n"
            "- Click 'No' to Replace current list\n"
            "- Click 'Cancel' to abort loading",
        )

        if ans is None:
            return

        if ans:
            # Append
            self.save_current_rule_state()
            old_len = len(self.rules)
            self.rules.extend(loaded_rules)
            self.selected_rule_idx = old_len
        else:
            # Replace
            self.rules = loaded_rules
            self.selected_rule_idx = 0

        self.sync_rule_combobox()
        self.load_rule_state(self.selected_rule_idx)
        self.trigger_update()
        messagebox.showinfo(
            "Rules Loaded", f"Successfully loaded {len(loaded_rules)} rule(s)!"
        )


if __name__ == "__main__":
    app = CapeYaraBuilderApp()
    app.mainloop()
