#!/usr/bin/env python3
"""
Minimal PE header reader - just enough to map between file offsets and RVAs and
to report the machine architecture. Used by the sample scanner (to annotate match
offsets with an RVA) and by yarg's PE input mode.

Pure stdlib. Not a general PE parser: no imports, exports or resources.
"""

import struct
from dataclasses import dataclass
from typing import List, Optional

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int


@dataclass
class PeInfo:
    machine: int
    image_base: int
    entry_point: int
    sections: List[Section]

    @property
    def is_64bit(self) -> bool:
        return self.machine == MACHINE_AMD64


class PeError(Exception):
    """The file is not a PE we can read."""


def parse_pe(data: bytes) -> PeInfo:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeError("not a PE file (missing MZ signature)")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise PeError("not a PE file (missing PE signature)")

    coff = e_lfanew + 4
    machine, num_sections = struct.unpack_from("<HH", data, coff)
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]

    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0] if opt + 2 <= len(data) else 0
    if magic == 0x20B:  # PE32+
        entry_point = struct.unpack_from("<I", data, opt + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        entry_point = struct.unpack_from("<I", data, opt + 16)[0]
        image_base = struct.unpack_from("<I", data, opt + 28)[0]

    sec_off = opt + opt_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].rstrip(b"\0")
        sections.append(
            Section(
                name=raw_name.decode("latin-1", "replace"),
                virtual_size=struct.unpack_from("<I", data, off + 8)[0],
                virtual_address=struct.unpack_from("<I", data, off + 12)[0],
                raw_size=struct.unpack_from("<I", data, off + 16)[0],
                raw_offset=struct.unpack_from("<I", data, off + 20)[0],
            )
        )

    return PeInfo(
        machine=machine,
        image_base=image_base,
        entry_point=entry_point,
        sections=sections,
    )


def rva_to_offset(pe: PeInfo, rva: int) -> Optional[int]:
    """File offset for an RVA, or None if it falls outside every section's raw data."""
    for s in pe.sections:
        size = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= rva < s.virtual_address + size:
            delta = rva - s.virtual_address
            if delta >= s.raw_size:
                return None  # inside virtual padding, not backed by file data
            return s.raw_offset + delta
    return None


def offset_to_rva(pe: PeInfo, offset: int) -> Optional[int]:
    """RVA for a file offset, or None if the offset is not inside a section."""
    for s in pe.sections:
        if s.raw_size and s.raw_offset <= offset < s.raw_offset + s.raw_size:
            return s.virtual_address + (offset - s.raw_offset)
    return None


def section_for_offset(pe: PeInfo, offset: int) -> Optional[Section]:
    for s in pe.sections:
        if s.raw_size and s.raw_offset <= offset < s.raw_offset + s.raw_size:
            return s
    return None
