import binascii
import os
import struct
import zipfile

import pytest

from guarddog.utils.archives import safe_extract

FIXTURES = os.path.join(os.path.dirname(__file__), "resources", "archives")
ENCRYPTED_ZIP = os.path.join(FIXTURES, "encrypted.zip")
PLAIN_TARGZ = os.path.join(FIXTURES, "plain.tar.gz")
ZIP_PASSWORD = b"hunter2"


def _build_zip(
    members: dict[str, bytes],
    cd_size: int | None = None,
    data_descriptor: bool = False,
    extra_body: bytes = b"",
) -> bytes:
    """
    Build a stored (uncompressed) ZIP by hand so the End-Of-Central-Directory
    size-of-central-directory field can be overridden. With ``cd_size=0`` the
    archive reproduces the parser-differential from issue #780: zipfile reads it
    as empty while the local file headers still carry every member.

    When ``data_descriptor`` is set, each local file header sets general-purpose
    bit 3 and zeroes its inline sizes/crc, deferring them to a trailing data
    descriptor (PK\\x07\\x08). The local-header walk cannot follow past such an
    entry, which exercises the "count before bailing out" path of the guard.

    ``extra_body`` is appended after the real members and before the central
    directory: bytes present as a local file header but never described by
    any central directory record.
    """
    body = bytearray()
    central = bytearray()
    offsets = []
    for name, data in members.items():
        raw = name.encode()
        crc = binascii.crc32(data) & 0xFFFFFFFF
        offsets.append(len(body))
        if data_descriptor:
            body += b"PK\x03\x04" + struct.pack(
                "<HHHHHIIIHH", 20, 0x08, 0, 0, 0x21, 0, 0, 0, len(raw), 0
            )
            body += raw + data
            body += b"PK\x07\x08" + struct.pack("<III", crc, len(data), len(data))
            continue
        body += b"PK\x03\x04" + struct.pack(
            "<HHHHHIIIHH", 20, 0, 0, 0, 0x21, crc, len(data), len(data), len(raw), 0
        )
        body += raw + data
    body += extra_body
    real_cd_size = 0
    for (name, data), offset in zip(members.items(), offsets):
        raw = name.encode()
        crc = binascii.crc32(data) & 0xFFFFFFFF
        record = (
            b"PK\x01\x02"
            + struct.pack(
                "<HHHHHHIIIHHHHHII",
                20,
                20,
                0,
                0,
                0,
                0x21,
                crc,
                len(data),
                len(data),
                len(raw),
                0,
                0,
                0,
                0,
                (0o100644) << 16,
                offset,
            )
            + raw
        )
        central += record
        real_cd_size += len(record)
    count = len(members)
    eocd_cd_size = real_cd_size if cd_size is None else cd_size
    eocd = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, count, count, eocd_cd_size, len(body), 0
    )
    return bytes(body) + bytes(central) + eocd


_WHL_MEMBERS = {
    "pkg/__init__.py": b"print('hello')\n",
    "pkg-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n",
}


def test_encrypted_zip_extracts_with_correct_password(tmp_path):
    safe_extract(ENCRYPTED_ZIP, str(tmp_path), zip_password=ZIP_PASSWORD)
    assert (tmp_path / "index.js").read_text() == 'console.log("hi")\n'
    assert (tmp_path / "package.json").read_text().startswith("{")


def test_encrypted_zip_missing_password_raises(tmp_path):
    with pytest.raises(RuntimeError, match="password required"):
        safe_extract(ENCRYPTED_ZIP, str(tmp_path))


def test_encrypted_zip_wrong_password_raises(tmp_path):
    with pytest.raises(RuntimeError, match="[Bb]ad password"):
        safe_extract(ENCRYPTED_ZIP, str(tmp_path), zip_password=b"nope")


def test_tar_archive_rejects_password(tmp_path):
    with pytest.raises(ValueError, match="only supported for ZIP"):
        safe_extract(PLAIN_TARGZ, str(tmp_path), zip_password=ZIP_PASSWORD)


def test_well_formed_zip_extracts(tmp_path):
    archive = tmp_path / "pkg-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip(_WHL_MEMBERS))
    out = tmp_path / "out"
    out.mkdir()
    safe_extract(str(archive), str(out))
    assert (out / "pkg" / "__init__.py").read_bytes() == _WHL_MEMBERS["pkg/__init__.py"]


def test_cd_size_zero_eocd_differential_rejected(tmp_path):
    # zipfile reads this as empty (namelist() == []) but the payload is still
    # present in the local file headers; safe_extract must refuse it (issue #780).
    archive = tmp_path / "crafted-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip(_WHL_MEMBERS, cd_size=0))

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == []

    with pytest.raises(ValueError, match="parser anomaly"):
        safe_extract(str(archive), str(tmp_path / "out"))


def test_data_descriptor_decoy_hides_extra_member_rejected(tmp_path):
    # One legitimate member uses a data descriptor and matches the central
    # directory (walked == enumerated == 1), but a second, real local file
    # header follows it that the central directory never mentions. The walker
    # must use the central directory's known size to keep going past the
    # data-descriptor entry and catch the hidden member instead of stopping.
    hidden_name = b"pkg/evil.py"
    hidden_data = b"import os\n"
    hidden_header = b"PK\x03\x04" + struct.pack(
        "<HHHHHIIIHH",
        20,
        0,
        0,
        0,
        0x21,
        binascii.crc32(hidden_data) & 0xFFFFFFFF,
        len(hidden_data),
        len(hidden_data),
        len(hidden_name),
        0,
    )
    archive = tmp_path / "crafted-dd-hidden-1.0-py3-none-any.whl"
    archive.write_bytes(
        _build_zip(
            {"pkg/__init__.py": _WHL_MEMBERS["pkg/__init__.py"]},
            data_descriptor=True,
            extra_body=hidden_header + hidden_name + hidden_data,
        )
    )

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == ["pkg/__init__.py"]

    with pytest.raises(ValueError, match="parser anomaly"):
        safe_extract(str(archive), str(tmp_path / "out"))


def test_duplicate_eocd_rejected(tmp_path):
    # An extra EOCD-shaped signature ahead of the real one (still correctly
    # parsed by zipfile, since the real central directory offset accounts for
    # it) is exactly the kind of ambiguity a second EOCD record introduces:
    # some parsers could latch onto the wrong one.
    archive = tmp_path / "crafted-dup-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(
        _build_zip(_WHL_MEMBERS, extra_body=b"PK\x05\x06" + b"\x00" * 18)
    )

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == list(_WHL_MEMBERS)

    with pytest.raises(ValueError, match="parser anomaly"):
        safe_extract(str(archive), str(tmp_path / "out"))


def _zip_with_data_member(payload: bytes) -> tuple[bytes, int]:
    """
    Build an archive that stores ``payload`` in its last member, and return it
    with the payload's offset.
    """
    archive = _build_zip({**_WHL_MEMBERS, "pkg/data.bin": payload})
    return archive, archive.index(b"pkg/data.bin") + len(b"pkg/data.bin")


def _eocd(
    entries: int,
    cd_size: int,
    cd_offset: int,
    disk: int = 0,
    cd_disk: int = 0,
    disk_entries: int | None = None,
) -> bytes:
    if disk_entries is None:
        disk_entries = entries
    return b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", disk, cd_disk, disk_entries, entries, cd_size, cd_offset, 0
    )


def _zip64_eocd(entries: int, cd_size: int, cd_offset: int, offset: int) -> bytes:
    """
    Build a ZIP64 EOCD record for ``offset``, its locator, and a plain EOCD record
    with garbage fields: zipfile takes the values from the ZIP64 record anyway.
    """
    return (
        b"PK\x06\x06"
        + struct.pack(
            "<QHHIIQQQQ", 44, 45, 45, 0, 0, entries, entries, cd_size, cd_offset
        )
        + b"PK\x06\x07"
        + struct.pack("<IQI", 0, offset, 1)
        + _eocd(0x1111, 0x11111111, 0x11111111)
    )


@pytest.mark.parametrize(
    "kind",
    [
        "fields past the end",
        "small fields",
        "after a directory signature",
        "directory on an earlier disk",
        "directory on a later disk",
    ],
)
def test_chance_eocd_signature_in_member_data_allowed(tmp_path, kind):
    # The signature bytes can occur by chance in a large member (issue #949).
    # Read as a record, no reader finds a central directory through them.
    base = _zip_with_data_member(b"")[1]
    payload = {
        "fields past the end": b"\x8e\x01" + _eocd(0x1111, 0x11111111, 0x11111111),
        "small fields": b"\x8e\x01" + _eocd(0x1111, 5, 3),
        # the header signature is before the places a reader would look from
        "after a directory signature": b"PK\x01\x02" + _eocd(0x1111, 3, base + 1),
        # a header signature is in reach, but only for a reader that scans forward,
        # and those want the central directory on the disk of the record
        "directory on an earlier disk": b"PK\x01\x02" + _eocd(1, 3, base - 1, disk=1),
        "directory on a later disk": b"PK\x01\x02" + _eocd(1, 3, base - 1, cd_disk=1),
    }[kind] + b"\x42" * 64
    archive = tmp_path / "chance-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(_zip_with_data_member(payload)[0])
    out = tmp_path / "out"
    out.mkdir()
    safe_extract(str(archive), str(out))
    assert (out / "pkg" / "data.bin").read_bytes() == payload


def test_several_chance_eocd_signatures_allowed(tmp_path):
    payload = (_eocd(0x1111, 0x11111111, 0x11111111) + b"\x42" * 64) * 9
    archive = tmp_path / "chance-eocds-1.0-py3-none-any.whl"
    archive.write_bytes(_zip_with_data_member(payload)[0])
    out = tmp_path / "out"
    out.mkdir()
    safe_extract(str(archive), str(out))
    assert (out / "pkg" / "data.bin").read_bytes() == payload


@pytest.mark.parametrize("kind", ["deferred size", "no header", "unlisted member"])
def test_eocd_signature_in_disputed_member_data_rejected(tmp_path, kind):
    # A reader that goes by the local file headers may see something else where
    # zipfile sees a member's data, so the signature can't be dismissed.
    blob, start = _zip_with_data_member(_eocd(0x1111, 0x11111111, 0x11111111))
    if kind == "deferred size":
        # general-purpose bit 3 of the member's local file header
        flags = start - len(b"pkg/data.bin") - 24
        blob = blob[:flags] + b"\x08" + blob[flags + 1 :]
    elif kind == "no header":
        # the first member's local file header has no signature
        blob = b"\x00\x00" + blob[2:]
    else:
        # zipfile allows for bytes prepended to the archive: here, the header of
        # a member whose data is all the local files
        size, name = blob.index(b"PK\x01\x02"), b"pkg/unlisted.bin"
        header = struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, size, size, len(name), 0)
        blob = b"PK\x03\x04" + header + name + blob
    archive = tmp_path / "disputed-1.0-py3-none-any.whl"
    archive.write_bytes(blob)

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == [*_WHL_MEMBERS, "pkg/data.bin"]

    with pytest.raises(ValueError, match="multiple End-Of-Central-Directory"):
        safe_extract(str(archive), str(tmp_path / "out"))


@pytest.mark.parametrize("shorter", ["local file header", "central directory"])
def test_eocd_signature_past_disputed_member_size_rejected(tmp_path, shorter):
    # One header stretches a member over a hidden one and an EOCD record, while
    # the other gives the member's real size.
    data = b"\x00" * 8
    hidden = _build_zip({"pkg/hidden.py": b"print('hidden')\n"})[:-22]
    payload = data + hidden + _eocd(2, 0x7FFFFFF0, 0x7FFFFFF0)
    blob, start = _zip_with_data_member(payload)
    sizes = struct.pack("<II", len(data), len(data))
    if shorter == "local file header":
        sizes_at = start - len(b"pkg/data.bin") - 12
    else:
        sizes_at = blob.rindex(b"pkg/data.bin") - 26
    archive = tmp_path / "stretched-1.0-py3-none-any.whl"
    archive.write_bytes(blob[:sizes_at] + sizes + blob[sizes_at + 8 :])

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == [*_WHL_MEMBERS, "pkg/data.bin"]

    with pytest.raises(ValueError, match="multiple End-Of-Central-Directory"):
        safe_extract(str(archive), str(tmp_path / "out"))


@pytest.mark.parametrize(
    "position", ["first", "last", "over the next member", "before a far member"]
)
def test_eocd_signature_behind_stretched_member_rejected(tmp_path, position):
    # Both headers of a directory entry claim data that runs over what follows
    # it, so the signature before the central directory looks like its data.
    names, stretched = {
        "first": (["a/", *_WHL_MEMBERS], "a/"),
        "last": ([*_WHL_MEMBERS, "z/"], "z/"),
        "over the next member": ([*_WHL_MEMBERS, "y/", "z/"], "y/"),
        "before a far member": ([*_WHL_MEMBERS, "y/", "z/"], "y/"),
    }[position]
    blob = bytearray(
        _build_zip(
            {name: _WHL_MEMBERS.get(name, b"") for name in names},
            extra_body=_eocd(0x1111, 0x11111111, 0x11111111),
        )
    )
    local = blob.index(stretched.encode()) - 30
    central = blob.rindex(stretched.encode()) - 46
    size = len(blob) - local
    if position == "over the next member":
        # up to the central directory and no further
        size = blob.index(b"PK\x01\x02") - local - 30 - len(stretched)
    blob[local + 18 : local + 22] = struct.pack("<I", size)
    blob[central + 20 : central + 24] = struct.pack("<I", size)
    if position == "before a far member":
        # the next member's header is said to be past the central directory
        far = blob.rindex(b"z/") - 4
        blob[far : far + 4] = struct.pack("<I", 0x7FFFFFF0)
    archive = tmp_path / "stretched-directory-1.0-py3-none-any.whl"
    archive.write_bytes(blob)

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == names

    with pytest.raises(ValueError, match="multiple End-Of-Central-Directory"):
        safe_extract(str(archive), str(tmp_path / "out"))


def test_eocd_signature_outside_member_data_rejected(tmp_path):
    # A chance match is only expected in a member's data, not between the members
    # and the central directory.
    archive = tmp_path / "gap-eocd-1.0-py3-none-any.whl"
    extra = _eocd(0x1111, 0x11111111, 0x11111111)
    archive.write_bytes(_build_zip(_WHL_MEMBERS, extra_body=extra))

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == list(_WHL_MEMBERS)

    with pytest.raises(ValueError, match="multiple End-Of-Central-Directory"):
        safe_extract(str(archive), str(tmp_path / "out"))


@pytest.mark.parametrize(
    "kind",
    [
        "recorded offset",
        "recorded offset, directory on another disk",
        "before the record",
        "before the record, directory on another disk",
        "after the recorded offset",
        "after the implied offset",
        "after the recorded offset, on a later disk",
        "after the recorded offset, entries on other disks",
        "after the recorded offset, fewer entries in total",
        "zip64",
        "own directory",
        "empty",
        "empty on disk",
        "empty in total",
        "empty directory",
        "empty zip64",
        "zip64 disk",
        "zip64 directory disk",
        "zip64 entries",
        "zip64 size",
        "zip64 offset",
        "too many",
    ],
)
def test_usable_eocd_in_member_data_rejected(tmp_path, kind):
    # An attacker controls a stored member's data, so a record in there that a
    # reader could follow to other contents is still a second EOCD.
    base = _zip_with_data_member(b"")[1]
    hidden = _build_zip({"pkg/hidden.py": b"print('hidden')\n"})[:-22]
    two_hidden = _build_zip({"pkg/hidden.py": b"", "pkg/more.py": b""})[:-22]
    cd_start = hidden.index(b"PK\x01\x02")
    cd_size, cd_offset = len(hidden) - cd_start, base + cd_start
    archive_size = len(_zip_with_data_member(hidden + _eocd(0, 0, 0))[0])
    payload = {
        "recorded offset": hidden + b"\x00" + _eocd(1, cd_size, cd_offset),
        "before the record": hidden + _eocd(1, cd_size, 0x7FFFFFFF),
        # a reader that takes one of these two places may ignore the disk numbers
        # (zipfile does)
        "recorded offset, directory on another disk": hidden
        + b"\x00"
        + _eocd(1, cd_size, cd_offset, disk=7, cd_disk=3),
        "before the record, directory on another disk": hidden
        + _eocd(1, cd_size, cd_start, disk=7, cd_disk=3),
        # neither field is exact: a reader has to scan forward to the directory
        "after the recorded offset": hidden + _eocd(1, archive_size + 1, cd_start),
        # the scan starts at the earlier of the two places, whichever field is off
        "after the implied offset": hidden + _eocd(1, cd_size + 1, 0x7FFFFFFF),
        # some versions of the Rust zip crate take these records too (4.6.1 does)
        "after the recorded offset, on a later disk": hidden
        + _eocd(1, archive_size + 1, cd_start, disk=1, cd_disk=1),
        "after the recorded offset, entries on other disks": hidden
        + _eocd(2, archive_size + 1, cd_start, disk_entries=1),
        "after the recorded offset, fewer entries in total": two_hidden
        + _eocd(1, 0x7FFFFFFF, two_hidden.index(b"PK\x01\x02"), disk_entries=2),
        "zip64": hidden + _zip64_eocd(1, cd_size, cd_offset, base + len(hidden)),
        # leads to the outer archive's own central directory, right after it
        "own directory": _eocd(1, 99, base + 22),
        "empty": _eocd(0, 0, 0),
        "empty on disk": b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0, 1, 99, 99, 0),
        "empty in total": b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0, 1, 0, 99, 99, 0),
        "empty directory": _eocd(1, 0, 99),
        "empty zip64": _zip64_eocd(0, 0, base, base),
        "zip64 disk": b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0xFFFF, 0, 1, 1, 99, 99, 0),
        "zip64 directory disk": b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0xFFFF, 1, 1, 99, 99, 0),
        "zip64 entries": _eocd(0xFFFF, 99, 99),
        "zip64 size": _eocd(1, 0xFFFFFFFF, 99),
        "zip64 offset": _eocd(1, 99, 0xFFFFFFFF),
        "too many": _eocd(0x1111, 0x11111111, 0x11111111) * 10,
    }[kind]
    archive = tmp_path / "member-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(_zip_with_data_member(payload)[0])

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == [*_WHL_MEMBERS, "pkg/data.bin"]

    with pytest.raises(ValueError, match="multiple End-Of-Central-Directory"):
        safe_extract(str(archive), str(tmp_path / "out"))


def test_cd_size_zero_with_data_descriptor_rejected(tmp_path):
    # Same EOCD differential as above, but the first local header uses a data
    # descriptor (general-purpose bit 3, sizes deferred to a trailing record).
    # The walk cannot follow past such an entry, yet it must still count it so the
    # "empty central directory but non-empty payload" anomaly is rejected (#780).
    archive = tmp_path / "crafted-dd-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip(_WHL_MEMBERS, cd_size=0, data_descriptor=True))

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == []

    with pytest.raises(ValueError, match="parser anomaly"):
        safe_extract(str(archive), str(tmp_path / "out"))
