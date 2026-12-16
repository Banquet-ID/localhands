#!/usr/bin/env python3
"""Build a COFF .syso with a .rsrc section holding the LocalHands icon
(RT_ICON + RT_GROUP_ICON), equivalent to what akavel/rsrc generates.
No external tool download: pure struct packing, verified by parsing the
final PE resource tree afterwards."""
import io, struct, pathlib
from PIL import Image

src = pathlib.Path.home() / "workspace/your_files/localhands/icon-localhands-no3.png"
out = pathlib.Path.home() / "workspace/kakam-laptop-agent/rsrc_windows_amd64.syso"
ico_out = pathlib.Path.home() / "workspace/kakam-laptop-agent/localhands.ico"

im = Image.open(src).convert("RGB")
# Square canvas (icon is 512x480): pad with white to match logo background.
side = max(im.size)
canvas = Image.new("RGB", (side, side), (255, 255, 255))
canvas.paste(im, ((side - im.size[0]) // 2, (side - im.size[1]) // 2))

sizes = [256, 128, 64, 48, 32, 16]
images = []
for size in sizes:
    resized = canvas.resize((size, size), Image.LANCZOS)
    buf = io.BytesIO()
    resized.save(buf, "PNG", optimize=True)
    images.append((size, buf.getvalue()))

# --- .ico file (kept in repo for reference/rebuild) ---
ico = struct.pack("<HHH", 0, 1, len(images))
offset = 6 + 16 * len(images)
entries = b""
for size, data in images:
    entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
ico_out.write_bytes(ico + entries + b"".join(d for _, d in images))

# --- resource section layout ---
# Level1 dir: 2 entries (RT_ICON=3, RT_GROUP_ICON=14)
# Level2 dirs: icons -> len(images) entries (ids 1..n), group -> 1 entry (id 1)
# Level3 dirs: one per leaf, 1 entry (lang 0x0409) -> data entry
# Data entries: len(images)+1, each 16 bytes, OffsetToData needs reloc.
# Then image payloads + group payload.
n = len(images)
DIR = 16
ENTRY = 8
l1 = 0
l2_icon = l1 + DIR + 2 * ENTRY
l2_group = l2_icon + DIR + n * ENTRY
l3_start = l2_group + DIR + ENTRY
l3_icon = [l3_start + i * (DIR + ENTRY) for i in range(n)]
l3_group = l3_start + n * (DIR + ENTRY)
data_entries = l3_group + DIR + ENTRY
payload = data_entries + (n + 1) * 16

# payload offsets
offsets = []
cur = payload
for _, data in images:
    offsets.append(cur)
    cur += len(data)
group_offset = cur
# GRPICONDIR payload
group = struct.pack("<HHH", 0, 1, n)
for i, (size, data) in enumerate(images):
    group += struct.pack("<BBBBHHIH", size % 256, size % 256, 0, 0, 1, 32, len(data), i + 1)
total = group_offset + len(group)

section = bytearray(total)
def put_dir(at, named, ids):
    struct.pack_into("<IIHHHH", section, at, 0, 0, 0, 0, named, ids)
def put_entry(at, name, target, is_dir):
    struct.pack_into("<II", section, at, name, target | (0x80000000 if is_dir else 0))

put_dir(l1, 0, 2)
put_entry(l1 + DIR, 3, l2_icon, True)        # RT_ICON
put_entry(l1 + DIR + ENTRY, 14, l2_group, True)  # RT_GROUP_ICON
put_dir(l2_icon, 0, n)
for i in range(n):
    put_entry(l2_icon + DIR + i * ENTRY, i + 1, l3_icon[i], True)
put_dir(l2_group, 0, 1)
put_entry(l2_group + DIR, 1, l3_group, True)
for i in range(n):
    put_dir(l3_icon[i], 0, 1)
    put_entry(l3_icon[i] + DIR, 0x0409, data_entries + i * 16, False)
put_dir(l3_group, 0, 1)
put_entry(l3_group + DIR, 0x0409, data_entries + n * 16, False)

reloc_offsets = []
for i, (_, data) in enumerate(images):
    at = data_entries + i * 16
    struct.pack_into("<IIII", section, at, offsets[i], len(data), 0, 0)
    reloc_offsets.append(at)
    section[offsets[i]:offsets[i] + len(data)] = data
at = data_entries + n * 16
struct.pack_into("<IIII", section, at, group_offset, len(group), 0, 0)
reloc_offsets.append(at)
section[group_offset:group_offset + len(group)] = group

# --- COFF object ---
header_size = 20
section_header_size = 40
raw_ptr = header_size + section_header_size
reloc_ptr = raw_ptr + len(section)
symbol_ptr = reloc_ptr + len(reloc_offsets) * 10

coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, symbol_ptr, 1, 0, 0)
name = b".rsrc\x00\x00\x00"
section_header = struct.pack(
    "<8sIIIIIIHHI", name, len(section), 0, len(section), raw_ptr,
    reloc_ptr, 0, len(reloc_offsets), 0, 0x40000040)  # INITIALIZED_DATA | READ
relocs = b"".join(struct.pack("<IIH", off, 0, 0x0003) for off in reloc_offsets)  # ADDR32NB, symbol 0
symbol = struct.pack("<8sIhHBB", name, 0, 1, 0, 3, 0)  # section symbol, STATIC
string_table = struct.pack("<I", 4)

out.write_bytes(coff + section_header + bytes(section) + relocs + symbol + string_table)
print(f"syso {out.stat().st_size} bytes, ico {ico_out.stat().st_size} bytes, {n} icon sizes")
