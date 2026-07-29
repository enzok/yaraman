#!/usr/bin/env python3
"""
CAPE Monitor YARA Builder
A self-contained desktop GUI for designing and validating YARA rules
used by the CAPE Sandbox monitor (capemon / YaraHarness).
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from yarg_engine import YargOptions, generate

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
    s = hex_str.strip()
    if s.startswith("{"):
        s = s[1:]
    if s.endswith("}"):
        s = s[:-1]
    s = s.strip()

    raw_tokens = [t for t in s.split() if t.strip()]
    tokens = []
    current_offset = 0

    for rt in raw_tokens:
        size = 1
        is_wildcard = False

        if rt.startswith("[") and rt.endswith("]"):
            val = rt[1:-1]
            is_wildcard = True
            if "-" in val:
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
            }
        )
        current_offset += size

    return tokens, current_offset


# ---------------------------------------------------------------------------
# YARA Rules Importer / Parser Logic
# ---------------------------------------------------------------------------
def strip_comments(text: str) -> str:
    import re

    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//.*$", "", text, flags=re.MULTILINE)
    return text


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

    rule["global_options"] = {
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
    rule["breakpoints"] = [
        {
            "enabled": False,
            "bp_type": "bp",
            "target": "",
            "offset_type": "start",
            "offset": "0",
            "action": "",
            "action_param": "",
            "hc": "1",
        }
        for _ in range(4)
    ]

    sysbp_raw_list = []
    softbp_raw_list = []
    softbp_action_raw_list = []

    for part in parts:
        if "=" in part:
            key, val = part.split("=", 1)
            key = key.strip()
            val = val.strip()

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
            else:
                m = re.match(r"^(bp|br|action|hc)(\d)$", key)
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
        else:
            flag = part.strip()
            if flag == "clear":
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
            pass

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
            pass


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
                "global_options": {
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
                },
                "breakpoints": [
                    {
                        "enabled": False,
                        "bp_type": "bp",
                        "target": "",
                        "offset_type": "start",
                        "offset": "0",
                        "action": "",
                        "action_param": "",
                        "hc": "1",
                    }
                    for _ in range(4)
                ],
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

        # Configure styles
        self.setup_styles()

        # Build UI layout
        self.build_ui()

        # Add initial blank rule
        self.add_new_rule(initial=True)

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

    def bind_mouse_wheel(self):
        def on_mouse_wheel(event):
            # Scroll main canvas
            self.main_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        def bind_widget(widget):
            # Skip scroll hijacking on text/listboxes
            if isinstance(widget, (tk.Text, tk.Listbox)):
                return
            widget.bind("<MouseWheel>", on_mouse_wheel)
            for child in widget.winfo_children():
                bind_widget(child)

        bind_widget(self.main_scroll_frame)
        self.main_canvas.bind("<MouseWheel>", on_mouse_wheel)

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
            type_combo = ttk.Combobox(
                bp_tab,
                textvariable=bp_type_var,
                values=["bp", "br", "sysbp", "softbp"],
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
                    "target_combo": target_combo,
                    "param_frame": param_frame,
                    "param_lbl": param_lbl,
                    "param_combo": param_combo,
                    "action_lbl": action_lbl,
                    "action_combo": action_combo,
                    "hc_lbl": hc_lbl,
                    "hc_entry": hc_entry,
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

        instructions = ttk.Label(
            frame,
            text="Click any byte below to bind its offset directly to your active breakpoint target (or to the Dump parameter field if focused):",
            foreground=FG_SECONDARY,
            font=("Segoe UI", 9),
        )
        instructions.pack(fill=tk.X, side=tk.TOP, pady=3)

        self.canvas_grid = tk.Canvas(
            frame,
            bg=BG_INPUT,
            highlightthickness=1,
            highlightbackground=BG_CARD,
            height=75,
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
        elif bp_type == "softbp":
            # Show action, hide hit count inputs
            cfg["action_lbl"].grid(row=5, column=0, sticky=tk.W, pady=3)
            cfg["action_combo"].grid(row=5, column=1, sticky=tk.W, pady=3, padx=2)
            cfg["hc_lbl"].grid_remove()
            cfg["hc_entry"].grid_remove()
        else:
            # Show action and hit count inputs
            cfg["action_lbl"].grid(row=5, column=0, sticky=tk.W, pady=3)
            cfg["action_combo"].grid(row=5, column=1, sticky=tk.W, pady=3, padx=2)
            cfg["hc_lbl"].grid(row=7, column=0, sticky=tk.W, pady=3)
            cfg["hc_entry"].grid(row=7, column=1, sticky=tk.W, pady=3, padx=2)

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
            "global_options": {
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
            },
            "breakpoints": [
                {
                    "enabled": False,
                    "bp_type": "bp",
                    "target": "",
                    "offset_type": "start",
                    "offset": "0",
                    "action": "",
                    "action_param": "",
                    "hc": "1",
                }
                for _ in range(4)
            ],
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

        # Breakpoints
        rule["breakpoints"] = []
        for cfg in self.bp_configs:
            rule["breakpoints"].append(
                {
                    "enabled": cfg["enabled"].get(),
                    "bp_type": cfg["bp_type"].get(),
                    "target": cfg["target"].get().strip(),
                    "offset_type": cfg["offset_type"].get(),
                    "offset": cfg["offset"].get().strip(),
                    "action": cfg["action"].get().strip(),
                    "action_param": cfg["action_param"].get().strip(),
                    "hc": cfg["hc"].get().strip(),
                }
            )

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

            self.on_action_change(bidx)

        self.rebuild_byte_explorer()
        self.trigger_update()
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
        self.update_yara_preview()
        self.run_validation()
        self.rebuild_byte_explorer()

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

        self.rebuild_byte_explorer()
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
        dlg.geometry("760x560")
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

        ttk.Label(
            dlg, text="Instruction bytes:", foreground=FG_SECONDARY, background=BG_MAIN
        ).pack(anchor=tk.W, padx=10, pady=(10, 2))

        input_text = tk.Text(
            dlg,
            height=4,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            relief="solid",
            bd=1,
            font=FONT_CODE,
            wrap=tk.WORD,
        )
        input_text.pack(fill=tk.X, padx=10)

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

        state = {"pattern": ""}

        def do_decode(event=None):
            opts = YargOptions(
                offset_mode=offset_labels[offset_var.get()],
                **{k: v.get() for k, v in opt_vars.items()},
            )
            decode_text.delete("1.0", tk.END)
            pattern_text.delete("1.0", tk.END)
            state["pattern"] = ""

            try:
                pattern, instrs, warnings = generate(
                    input_text.get("1.0", tk.END), opts
                )
            except ValueError as exc:
                decode_text.insert(tk.END, f"[!] {exc}\n", "err")
                return

            for instr in instrs:
                raw = " ".join(f"{b:02X}" for b in instr.raw)
                decode_text.insert(
                    tk.END,
                    f"{instr.offset:4d}  {instr.length:2d}  {raw:<26}  "
                    f"{' '.join(instr.tokens)}\n",
                )
            for msg in warnings:
                decode_text.insert(tk.END, f"[!] {msg}\n", "warn")

            state["pattern"] = pattern
            pattern_text.insert(tk.END, pattern)

        btn_frame = ttk.Frame(dlg, padding=10)
        btn_frame.pack(fill=tk.X)

        def do_insert():
            if not state["pattern"]:
                messagebox.showwarning(
                    "Nothing to insert",
                    "Decode some instruction bytes first.",
                    parent=dlg,
                )
                return
            self.strings.append(
                (
                    f"$pat_{len(self.strings) + 1}",
                    f"{{{state['pattern']}}}",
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
        input_text.focus_set()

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

            self.rebuild_byte_explorer()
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

        self.rebuild_byte_explorer()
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

        if cfg["action"].get() == "dump" and is_param_focused:
            mode = cfg["offset_type"].get()
            if mode == "start":
                param_val = f"{selected_str_name}+{offset}"
            else:
                delta = offset - self.parsed_total_len + 1
                sign = "+" if delta >= 0 else ""
                param_val = f"{selected_str_name}*{sign}{delta}"
            cfg["action_param"].set(param_val)
        else:
            cfg["target"].set(selected_str_name)
            mode = cfg["offset_type"].get()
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

    def rebuild_byte_explorer(self):
        for w in self.grid_frame.winfo_children():
            w.destroy()

        if not self.strings or self.selected_string_idx >= len(self.strings):
            return

        item = self.strings[self.selected_string_idx]
        is_bytes = (
            item[2]
            if len(item) == 5
            else (item[1].strip().startswith("{") and item[1].strip().endswith("}"))
        )

        if not is_bytes:
            lbl = ttk.Label(
                self.grid_frame,
                text="Interactive Byte Explorer is only available for Byte/Hex Patterns.",
                foreground=FG_SECONDARY,
                font=("Segoe UI", 10, "italic"),
            )
            lbl.pack(pady=20, padx=10)
            return

        current_val = item[1]

        try:
            tokens, total_len = parse_yara_hex(current_val)
            self.parsed_tokens = tokens
            self.parsed_total_len = total_len
        except Exception as exc:
            lbl = ttk.Label(
                self.grid_frame,
                text=f"Error parsing hex: {exc}",
                foreground=ACCENT_ERROR,
            )
            lbl.pack()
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

        cols_limit = 16
        r, c = 0, 0

        for tok in tokens:
            size = tok["size"]
            for i in range(size):
                byte_offset = tok["start_offset"] + i
                label_txt = tok["label"]
                if size > 1:
                    label_txt = f"{tok['label']}[{i}]"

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

                cell_btn = tk.Button(
                    self.grid_frame,
                    text=label_txt,
                    width=max(5, len(label_txt)),
                    height=1,
                    bg=cell_bg,
                    fg=cell_fg,
                    activebackground=active_bg,
                    activeforeground=active_fg,
                    relief="solid",
                    bd=1,
                    font=("Consolas", 8),
                    padx=1,
                    pady=0,
                    command=lambda off=byte_offset: self.on_byte_click(off),
                )
                cell_btn.grid(row=r, column=c, padx=1, pady=1, sticky=tk.NSEW)

                ToolTip(
                    cell_btn,
                    f"Byte Offset: {byte_offset}\nEnd-relative (Offset from *): {byte_offset - total_len + 1}",
                )

                c += 1
                if c >= cols_limit:
                    c = 0
                    r += 1

        # Rebind mouse wheel to pick up new grid cell buttons
        self.bind_mouse_wheel()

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
            try:
                yara.compile(source=self.preview_text.get("1.0", tk.END))
            except yara.SyntaxError as e:
                warnings.append(f"[!] YARA Syntax Error: {e}")
            except Exception as e:
                warnings.append(f"[!] YARA Compiler Error: {e}")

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

    def copy_to_clipboard(self):
        text = self.preview_text.get("1.0", tk.END)
        self.clipboard_clear()
        self.clipboard_append(text)
        messagebox.showinfo(
            "Clipboard",
            "Complete YARA rules document copied to clipboard successfully!",
        )

    def save_to_file(self):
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
