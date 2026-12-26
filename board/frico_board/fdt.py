# SPDX-License-Identifier: MIT
"""Pure-Python Flattened Device Tree (FDT v17 .dtb/.dtbo) and DTS source parser.

Designed for offline Linux board enablement audits without external Python
dependencies. Supports compiled Devicetree blobs (Devicetree Spec v0.4 Ch. 5)
and unpreprocessed .dts/.dtsi/.dtso source files.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import struct

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009
FDT_HEADER_SIZE = 40
MAX_NODE_DEPTH = 64

# Verified from Linux include/dt-bindings/arm/qcom,ids.h
KNOWN_DT_MACROS: dict[str, int] = {
    "QCOM_ID_SM8150": 339,
    "QCOM_ID_SM8250": 356,
    "QCOM_ID_SM8350": 439,
    "QCOM_ID_QRB5165": 455,
    "QCOM_ID_SM8450": 457,
    "QCOM_ID_SM8550": 519,
    "QCOM_ID_SAR2130P": 525,
    "QCOM_ID_SM8650": 557,
    "QCOM_ID_SM8750": 618,
    "QCOM_BOARD_ID_MTP": 8,
    "QCOM_BOARD_ID_DRAGONBOARD": 10,
    "QCOM_BOARD_ID_QRD": 11,
    "QCOM_BOARD_ID_SBC": 24,
}


class FdtParseError(ValueError):
    """Raised when a binary FDT blob or DTS source cannot be parsed safely."""


@dataclass
class DtNode:
    path: str
    name: str
    label: str | None = None
    status: str = "okay"
    compatibles: list[str] = field(default_factory=list)
    firmware_names: list[str] = field(default_factory=list)
    properties: dict[str, object] = field(default_factory=dict)

    @property
    def is_enabled(self) -> bool:
        return self.status not in ("disabled", "fail")


@dataclass
class ReservedRegion:
    name: str
    path: str
    base: int | None
    size: int | None
    dynamic_size: int | None = None
    no_map: bool = False
    reusable: bool = False
    compatibles: list[str] = field(default_factory=list)
    console_size: int | None = None
    pmsg_size: int | None = None

    @property
    def end(self) -> int | None:
        if self.base is None or self.size is None:
            return None
        return self.base + self.size


@dataclass
class DeviceTreeDocument:
    source_kind: str  # "dtb" or "dts"
    source_path: str
    is_overlay: bool = False
    fdt_version: int | None = None
    total_size: int | None = None
    includes: list[str] = field(default_factory=list)
    root_model: str | None = None
    root_compatibles: list[str] = field(default_factory=list)
    backup_model: str | None = None
    backup_compatibles: list[str] = field(default_factory=list)
    qcom_msm_id: list[tuple[int, int]] = field(default_factory=list)
    qcom_board_id: list[tuple[int, int]] = field(default_factory=list)
    nodes: list[DtNode] = field(default_factory=list)
    node_refs: set[str] = field(default_factory=set)
    reserved_regions: list[ReservedRegion] = field(default_factory=list)
    symbols: dict[str, str] = field(default_factory=dict)
    fixups: dict[str, list[str]] = field(default_factory=dict)
    overlay_root_writes: list[str] = field(default_factory=list)
    deleted_nodes: list[str] = field(default_factory=list)
    mem_rsvmap: list[tuple[int, int]] = field(default_factory=list)
    aliases: dict[str, str] = field(default_factory=dict)
    invalid_backups: set[str] = field(default_factory=set)

    def record_root_writes(self, keys: list[str]) -> None:
        for key in keys:
            if key not in self.overlay_root_writes:
                self.overlay_root_writes.append(key)


def _align4(offset: int) -> int:
    return (offset + 3) & ~3


def _decode_string_list(raw: bytes) -> list[str]:
    if not raw:
        return []
    parts = raw.split(b"\x00")
    out: list[str] = []
    for part in parts:
        if part:
            out.append(part.decode("utf-8", errors="replace"))
    return out


def _decode_u32_cells(raw: bytes) -> list[int]:
    if not raw or (len(raw) % 4) != 0:
        return []
    count = len(raw) // 4
    return list(struct.unpack(f">{count}I", raw))


def _cells_to_int(cells: list[int]) -> int | None:
    if not cells:
        return None
    val = 0
    for c in cells:
        val = (val << 32) | (c & 0xFFFFFFFF)
    return val


def _pairs_from_cells(cells: list[int]) -> list[tuple[int, int]]:
    pairs: list[tuple[int, int]] = []
    for idx in range(0, len(cells) - 1, 2):
        pairs.append((cells[idx], cells[idx + 1]))
    return pairs


def parse_dtb_bytes(data: bytes, source_path: str = "<memory>") -> DeviceTreeDocument:
    """Parse a compiled FDT v17 binary (.dtb or .dtbo) from bytes."""
    if len(data) < FDT_HEADER_SIZE:
        raise FdtParseError(
            f"Truncated FDT header ({len(data)} bytes < {FDT_HEADER_SIZE}): {source_path}"
        )

    (
        magic,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        version,
        last_comp_version,
        _boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    ) = struct.unpack(">10I", data[:FDT_HEADER_SIZE])

    if magic != FDT_MAGIC:
        raise FdtParseError(
            f"Invalid FDT magic 0x{magic:08x} (expected 0x{FDT_MAGIC:08x}): {source_path}"
        )
    if totalsize < FDT_HEADER_SIZE or totalsize > len(data):
        raise FdtParseError(
            f"Invalid FDT totalsize {totalsize} for {len(data)}-byte input: {source_path}"
        )
    if version < 16 or last_comp_version > 17:
        raise FdtParseError(
            f"Unsupported FDT version {version} (last_comp={last_comp_version}): {source_path}"
        )
    if (off_dt_struct % 4) != 0:
        raise FdtParseError(
            f"Unaligned FDT structure block offset 0x{off_dt_struct:x}: {source_path}"
        )
    if off_dt_struct < FDT_HEADER_SIZE or off_dt_struct + size_dt_struct > totalsize:
        raise FdtParseError(
            f"FDT structure block out of bounds (off={off_dt_struct}, size={size_dt_struct}, total={totalsize})"
        )
    if off_dt_strings < FDT_HEADER_SIZE or off_dt_strings + size_dt_strings > totalsize:
        raise FdtParseError(
            f"FDT strings block out of bounds (off={off_dt_strings}, size={size_dt_strings}, total={totalsize})"
        )
    if off_mem_rsvmap < FDT_HEADER_SIZE or off_mem_rsvmap > totalsize:
        raise FdtParseError(
            f"FDT memory reservation block out of bounds (off={off_mem_rsvmap}, total={totalsize})"
        )

    doc = DeviceTreeDocument(
        source_kind="dtb",
        source_path=source_path,
        fdt_version=version,
        total_size=totalsize,
    )

    # Parse memory reservation block
    rsv_pos = off_mem_rsvmap
    while rsv_pos + 16 <= totalsize:
        addr, size = struct.unpack(">2Q", data[rsv_pos : rsv_pos + 16])
        rsv_pos += 16
        if addr == 0 and size == 0:
            break
        doc.mem_rsvmap.append((addr, size))

    strings_block = data[off_dt_strings : off_dt_strings + size_dt_strings]
    struct_end = off_dt_struct + size_dt_struct
    pos = off_dt_struct

    def read_string(nameoff: int) -> str:
        if nameoff >= len(strings_block):
            raise FdtParseError(
                f"FDT string offset {nameoff} out of range ({len(strings_block)})"
            )
        nul = strings_block.find(b"\x00", nameoff)
        if nul == -1:
            raise FdtParseError(
                f"Unterminated FDT property name at string offset {nameoff}"
            )
        return strings_block[nameoff:nul].decode("utf-8", errors="replace")

    node_stack: list[tuple[str, str, dict[str, bytes]]] = []
    parsed_raw_nodes: list[tuple[str, str, dict[str, bytes]]] = []
    saw_end = False

    while pos + 4 <= struct_end:
        (token,) = struct.unpack(">I", data[pos : pos + 4])
        pos += 4

        if token == FDT_NOP:
            continue
        if token == FDT_END:
            saw_end = True
            break
        if token == FDT_BEGIN_NODE:
            if len(node_stack) >= MAX_NODE_DEPTH:
                raise FdtParseError(f"FDT node nesting exceeds {MAX_NODE_DEPTH} levels")
            nul = data.find(b"\x00", pos, struct_end)
            if nul == -1:
                raise FdtParseError("Unterminated FDT node name in structure block")
            name = data[pos:nul].decode("utf-8", errors="replace")
            pos = _align4(nul + 1)
            if not node_stack:
                path = "/"
            else:
                parent_path = node_stack[-1][0]
                path = f"/{name}" if parent_path == "/" else f"{parent_path}/{name}"
            node_stack.append((path, name, {}))
        elif token == FDT_END_NODE:
            if not node_stack:
                raise FdtParseError("Unexpected FDT_END_NODE with empty node stack")
            parsed_raw_nodes.append(node_stack.pop())
        elif token == FDT_PROP:
            if not node_stack:
                raise FdtParseError("FDT_PROP encountered outside any node")
            if pos + 8 > struct_end:
                raise FdtParseError("Truncated FDT_PROP header in structure block")
            prop_len, nameoff = struct.unpack(">2I", data[pos : pos + 8])
            pos += 8
            if pos + prop_len > struct_end:
                raise FdtParseError(
                    f"Truncated FDT_PROP payload ({prop_len} bytes exceeds structure block)"
                )
            prop_name = read_string(nameoff)
            prop_val = data[pos : pos + prop_len]
            pos = _align4(pos + prop_len)
            node_stack[-1][2][prop_name] = prop_val
        else:
            raise FdtParseError(
                f"Unknown FDT token 0x{token:08x} at offset 0x{pos - 4:x}"
            )

    if not saw_end:
        raise FdtParseError("FDT structure block missing terminating FDT_END token")
    if node_stack:
        raise FdtParseError(
            f"Unclosed FDT nodes remaining at FDT_END: {len(node_stack)}"
        )

    # Build lookup by path to inspect parent #address-cells/#size-cells, symbols and overlay targets
    by_path: dict[str, dict[str, bytes]] = {
        p: props for p, _, props in parsed_raw_nodes
    }

    # Pre-populate symbol reverse map (path -> symbol label) so reserved-memory nodes
    # compiled with `-@` retain their symbolic label (e.g. adsp_mem for memory@8a100000).
    path_to_label: dict[str, str] = {}
    if "/__symbols__" in by_path:
        for sym_name, sym_val in by_path["/__symbols__"].items():
            vals = _decode_string_list(sym_val)
            if vals:
                doc.symbols[sym_name] = vals[0]
                doc.node_refs.add(sym_name)
                path_to_label.setdefault(vals[0], sym_name)

    rsv_addr_cells = 2
    rsv_size_cells = 2
    if "/reserved-memory" in by_path:
        ac = _decode_u32_cells(by_path["/reserved-memory"].get("#address-cells", b""))
        sc = _decode_u32_cells(by_path["/reserved-memory"].get("#size-cells", b""))
        if ac:
            rsv_addr_cells = ac[0]
        if sc:
            rsv_size_cells = sc[0]

    # Detect whether this binary is an overlay (.dtbo) before inspecting root writes
    if "/__fixups__" in by_path or any(
        p.startswith("/fragment@") and p.count("/") == 1 for p in by_path
    ):
        doc.is_overlay = True

    for path, name, raw_props in parsed_raw_nodes:
        if path == "/":
            models = _decode_string_list(raw_props.get("model", b""))
            doc.root_model = models[0] if models else None
            doc.root_compatibles = _decode_string_list(raw_props.get("compatible", b""))
            b_models = _decode_string_list(raw_props.get("pico4,model", b""))
            doc.backup_model = b_models[0] if b_models else None
            doc.backup_compatibles = _decode_string_list(
                raw_props.get("pico4,compatible", b"")
            )
            doc.qcom_msm_id = _pairs_from_cells(
                _decode_u32_cells(raw_props.get("qcom,msm-id", b""))
            )
            doc.qcom_board_id = _pairs_from_cells(
                _decode_u32_cells(raw_props.get("qcom,board-id", b""))
            )
            # Linux copies the entire saved value and length, not just the first
            # decoded string. Empty properties are present and get copied too.
            for key in ("compatible", "model"):
                saved = raw_props.get(f"pico4,{key}")
                if saved is not None and (
                    not saved.endswith(b"\0")
                    or not all(saved[:-1].split(b"\0"))
                    or (key == "model" and len(b_models) != 1)
                    or (key in raw_props and saved != raw_props[key])
                ):
                    doc.invalid_backups.add(key)
        elif path == "/__symbols__":
            continue
        elif path == "/__fixups__":
            doc.is_overlay = True
            for sym_name, sym_val in raw_props.items():
                doc.fixups[sym_name] = _decode_string_list(sym_val)
            continue
        elif path == "/aliases":
            for alias_name, alias_val in raw_props.items():
                vals = _decode_string_list(alias_val)
                if vals:
                    doc.aliases[alias_name] = vals[0]
            continue

        # Detect compiled DTBO fragment targeting root node "/"
        payload = by_path.get(f"{path}/__overlay__")
        if path.count("/") == 1 and payload is not None:
            doc.is_overlay = True
            if "target" not in raw_props and raw_props.get("target-path") == b"/\0":
                doc.record_root_writes(list(payload))

        status_vals = _decode_string_list(raw_props.get("status", b""))
        status = status_vals[0] if status_vals else "okay"
        compats = _decode_string_list(raw_props.get("compatible", b""))
        fw_names = _decode_string_list(raw_props.get("firmware-name", b""))

        clean_props: dict[str, object] = {}
        for k, v in raw_props.items():
            if k in ("compatible", "firmware-name", "status", "model", "label"):
                clean_props[k] = _decode_string_list(v)
            elif len(v) == 0:
                clean_props[k] = True
            elif (len(v) % 4) == 0 and len(v) <= 64:
                clean_props[k] = _decode_u32_cells(v)
            else:
                clean_props[k] = f"<{len(v)} bytes>"

        node = DtNode(
            path=path,
            name=name,
            label=path_to_label.get(path),
            status=status,
            compatibles=compats,
            firmware_names=fw_names,
            properties=clean_props,
        )
        doc.nodes.append(node)
        if name:
            base_name = name.split("@", 1)[0]
            doc.node_refs.add(base_name)

        # Reserved-memory child extraction
        if path.startswith("/reserved-memory/") and path.count("/") == 2:
            reg_cells = _decode_u32_cells(raw_props.get("reg", b""))
            base_val: int | None = None
            size_val: int | None = None
            if len(reg_cells) >= rsv_addr_cells + rsv_size_cells:
                base_val = _cells_to_int(reg_cells[:rsv_addr_cells])
                size_val = _cells_to_int(
                    reg_cells[rsv_addr_cells : rsv_addr_cells + rsv_size_cells]
                )
            dyn_cells = _decode_u32_cells(raw_props.get("size", b""))
            dyn_size = _cells_to_int(dyn_cells) if dyn_cells else None
            c_cells = _decode_u32_cells(raw_props.get("console-size", b""))
            p_cells = _decode_u32_cells(raw_props.get("pmsg-size", b""))
            doc.reserved_regions.append(
                ReservedRegion(
                    name=path_to_label.get(path) or name,
                    path=path,
                    base=base_val,
                    size=size_val,
                    dynamic_size=dyn_size,
                    no_map="no-map" in raw_props,
                    reusable="reusable" in raw_props,
                    compatibles=compats,
                    console_size=_cells_to_int(c_cells) if c_cells else None,
                    pmsg_size=_cells_to_int(p_cells) if p_cells else None,
                )
            )

    return doc


def _strip_dts_comments(text: str) -> str:
    """Strip C-style /* ... */ and // ... comments while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


_STRING_LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CELL_GROUP_RE = re.compile(r"<([^>]*)>")


def _parse_dts_strings(rhs: str) -> list[str]:
    return [m.group(1) for m in _STRING_LIT_RE.finditer(rhs)]


def _parse_dts_cells(rhs: str) -> list[int]:
    vals: list[int] = []
    for grp in _CELL_GROUP_RE.finditer(rhs):
        for tok in grp.group(1).split():
            tok = tok.strip()
            if not tok:
                continue
            if tok in KNOWN_DT_MACROS:
                vals.append(KNOWN_DT_MACROS[tok])
            elif tok.startswith(("0x", "0X")):
                try:
                    vals.append(int(tok, 16))
                except ValueError:
                    pass
            elif tok.isdigit():
                vals.append(int(tok, 10))
    return vals


def parse_dts_text(text: str, source_path: str = "<memory>") -> DeviceTreeDocument:
    """Parse an unpreprocessed Devicetree source (.dts/.dtsi/.dtso) document."""
    doc = DeviceTreeDocument(source_kind="dts", source_path=source_path)

    for inc_match in re.finditer(
        r'^\s*#include\s+[<"]([^>"]+)[>"]', text, re.MULTILINE
    ):
        doc.includes.append(inc_match.group(1))

    stripped = _strip_dts_comments(text)
    # Remove remaining preprocessor directives (#include, #define, etc.)
    cleaned_lines = [
        line
        for line in stripped.splitlines()
        if not re.match(r"^\s*#(?![\w-]+\s*=)", line)
    ]
    body = "\n".join(cleaned_lines)

    if re.search(r"/plugin/\s*;", body):
        doc.is_overlay = True

    for del_match in re.finditer(r"/delete-node/\s+([^;]+);", body):
        doc.deleted_nodes.append(del_match.group(1).strip())

    # Recursive-descent tokenizer over statements & nested node blocks
    n = len(body)
    i = 0

    def skip_ws(idx: int) -> int:
        while idx < n and body[idx].isspace():
            idx += 1
        return idx

    def read_until(idx: int, stop_chars: str) -> tuple[str, int]:
        start = idx
        in_str = False
        angle = 0
        while idx < n:
            ch = body[idx]
            if in_str:
                if ch == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "&" and idx + 1 < n and body[idx + 1] == "{":
                    # DTS path reference like &{/soc@0/remoteproc@17300000/...}
                    close = body.find("}", idx + 2)
                    if close != -1:
                        idx = close + 1
                        continue
                elif ch == "<":
                    angle += 1
                elif ch == ">" and angle > 0:
                    angle -= 1
                elif angle == 0 and ch in stop_chars:
                    break
            idx += 1
        return body[start:idx], idx

    payloads: dict[str, list[str]] = {}

    def parse_block(
        idx: int, current_path: str, current_name: str, current_label: str | None
    ) -> int:
        raw_props: dict[str, str] = {}
        while idx < n:
            idx = skip_ws(idx)
            if idx >= n:
                break
            if body[idx] == "}":
                idx += 1
                idx = skip_ws(idx)
                if idx < n and body[idx] == ";":
                    idx += 1
                break

            stmt, next_idx = read_until(idx, ";{}")
            if next_idx >= n:
                break
            delim = body[next_idx]
            stmt_clean = " ".join(stmt.strip().split())

            if delim == ";":
                idx = next_idx + 1
                if not stmt_clean or stmt_clean.startswith("/"):
                    continue
                if "=" in stmt_clean:
                    # Preserve whitespace in literal model and compatible strings.
                    k, v = stmt.split("=", 1)
                    raw_props[k.strip()] = v.strip()
                else:
                    raw_props[stmt_clean] = ""
            elif delim == "{":
                idx = next_idx + 1
                child_label: str | None = None
                child_header = stmt_clean
                if child_header.startswith("&"):
                    ref_name = child_header[1:].strip()
                    if ref_name.startswith("{") and ref_name.endswith("}"):
                        child_path = ref_name[1:-1]
                        child_name = child_path.rsplit("/", 1)[-1] or "/"
                    else:
                        child_label = ref_name
                        child_name = ref_name
                        child_path = f"&{ref_name}"
                        doc.node_refs.add(ref_name)
                        if doc.is_overlay:
                            doc.fixups.setdefault(ref_name, []).append(
                                "dts-overlay-ref"
                            )
                elif child_header == "/":
                    child_path = "/"
                    child_name = ""
                else:
                    if ":" in child_header and not child_header.startswith("/"):
                        maybe_label, rest = child_header.split(":", 1)
                        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", maybe_label.strip()):
                            child_label = maybe_label.strip()
                            child_header = rest.strip()
                            doc.node_refs.add(child_label)
                    child_name = child_header
                    if current_path in ("", "/"):
                        child_path = f"/{child_name}"
                    else:
                        child_path = f"{current_path}/{child_name}"
                idx = parse_block(idx, child_path, child_name, child_label)
            elif delim == "}":
                idx = next_idx
                break

        if current_path == "<top>":
            return idx

        # Finalize this node
        if doc.is_overlay and current_path == "/" and current_name == "/":
            # &{/} is an applied payload; / { ... } is container metadata.
            doc.record_root_writes(list(raw_props))
        elif current_path == "/":
            if "model" in raw_props:
                models = _parse_dts_strings(raw_props["model"])
                if models:
                    doc.root_model = models[0]
            if "compatible" in raw_props:
                doc.root_compatibles.extend(_parse_dts_strings(raw_props["compatible"]))
            if "pico4,model" in raw_props:
                bm = _parse_dts_strings(raw_props["pico4,model"])
                if bm:
                    doc.backup_model = bm[0]
            if "pico4,compatible" in raw_props:
                doc.backup_compatibles.extend(
                    _parse_dts_strings(raw_props["pico4,compatible"])
                )
            if "qcom,msm-id" in raw_props:
                doc.qcom_msm_id.extend(
                    _pairs_from_cells(_parse_dts_cells(raw_props["qcom,msm-id"]))
                )
            if "qcom,board-id" in raw_props:
                doc.qcom_board_id.extend(
                    _pairs_from_cells(_parse_dts_cells(raw_props["qcom,board-id"]))
                )
            for key in ("compatible", "model"):
                saved_rhs = raw_props.get(f"pico4,{key}")
                if saved_rhs is not None:
                    values = _parse_dts_strings(saved_rhs)
                    if (
                        not values
                        or not all(values)
                        or (key == "model" and len(values) != 1)
                    ):
                        doc.invalid_backups.add(key)
        elif current_name == "__overlay__" and current_path.count("/") == 2:
            payloads[current_path.rsplit("/", 1)[0]] = list(raw_props)
        elif current_path in payloads:
            doc.is_overlay = True
            if "target" not in raw_props and raw_props.get("target-path") == '"/"':
                doc.record_root_writes(payloads[current_path])

        if current_path == "/aliases":
            for k, v in raw_props.items():
                vals = _parse_dts_strings(v)
                doc.aliases[k] = vals[0] if vals else v
        elif current_path == "/__symbols__":
            for k, v in raw_props.items():
                vals = _parse_dts_strings(v)
                if vals:
                    doc.symbols[k] = vals[0]
                    doc.node_refs.add(k)
            return idx

        status_vals = (
            _parse_dts_strings(raw_props["status"]) if "status" in raw_props else []
        )
        status = status_vals[0] if status_vals else "okay"
        compats = (
            _parse_dts_strings(raw_props["compatible"])
            if "compatible" in raw_props
            else []
        )
        fw_names = (
            _parse_dts_strings(raw_props["firmware-name"])
            if "firmware-name" in raw_props
            else []
        )

        node = DtNode(
            path=current_path,
            name=current_name,
            label=current_label,
            status=status,
            compatibles=compats,
            firmware_names=fw_names,
            properties=dict(raw_props),
        )
        doc.nodes.append(node)
        if current_name:
            doc.node_refs.add(current_name.split("@", 1)[0])

        # Capture reserved-memory children and top-level *_mem / *_region overrides
        is_rsv_child = (
            current_path.startswith("/reserved-memory/")
            and current_path.count("/") == 2
        )
        is_rsv_override = (
            current_path.startswith("&")
            and (
                current_name.endswith(("_mem", "_region")) or current_name == "ramoops"
            )
            and ("reg" in raw_props or "size" in raw_props)
        )
        if is_rsv_child or is_rsv_override:
            reg_cells = _parse_dts_cells(raw_props["reg"]) if "reg" in raw_props else []
            base_val: int | None = None
            size_val: int | None = None
            if len(reg_cells) >= 4:
                base_val = _cells_to_int(reg_cells[:2])
                size_val = _cells_to_int(reg_cells[2:4])
            elif len(reg_cells) == 2:
                base_val = reg_cells[0]
                size_val = reg_cells[1]
            dyn_cells = (
                _parse_dts_cells(raw_props["size"]) if "size" in raw_props else []
            )
            dyn_size = _cells_to_int(dyn_cells) if dyn_cells else None
            c_cells = (
                _parse_dts_cells(raw_props["console-size"])
                if "console-size" in raw_props
                else []
            )
            p_cells = (
                _parse_dts_cells(raw_props["pmsg-size"])
                if "pmsg-size" in raw_props
                else []
            )
            doc.reserved_regions.append(
                ReservedRegion(
                    name=current_label or current_name,
                    path=current_path,
                    base=base_val,
                    size=size_val,
                    dynamic_size=dyn_size,
                    no_map="no-map" in raw_props,
                    reusable="reusable" in raw_props,
                    compatibles=compats,
                    console_size=_cells_to_int(c_cells) if c_cells else None,
                    pmsg_size=_cells_to_int(p_cells) if p_cells else None,
                )
            )
        return idx

    parse_block(i, "<top>", "", None)
    return doc


def load_devicetree(path: Path) -> DeviceTreeDocument:
    """Auto-detect and parse either a compiled .dtb/.dtbo binary or a .dts/.dtsi/.dtso file."""
    raw = path.read_bytes()
    if len(raw) >= 4 and struct.unpack(">I", raw[:4])[0] == FDT_MAGIC:
        return parse_dtb_bytes(raw, source_path=str(path))
    if path.suffix.lower() in (".dtb", ".dtbo"):
        return parse_dtb_bytes(raw, source_path=str(path))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FdtParseError(
            f"Input is neither a valid FDT binary nor UTF-8 DTS text: {path}"
        ) from exc
    return parse_dts_text(text, source_path=str(path))
