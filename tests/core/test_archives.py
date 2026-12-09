import binascii
import io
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


def test_eocd_signature_inside_member_data_allowed(tmp_path):
    # Compressed member data can contain the EOCD signature by chance (#949).
    # Read as a record, such a match points at no central directory header, so
    # no parser can use it and the archive must still extract.
    chance_match = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0x1234, 0x5678, 0x9ABC, 0xDEF0, 0x0F0F0F0F, 0x27000000, 0x7531
    )
    members = dict(_WHL_MEMBERS)
    members["pkg/data.bin"] = b"\x8e\x01" + chance_match + b"\x42" * 64
    archive = tmp_path / "chance-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip(members))

    out = tmp_path / "out"
    out.mkdir()
    safe_extract(str(archive), str(out))
    assert (out / "pkg" / "data.bin").read_bytes() == members["pkg/data.bin"]


def test_plausible_eocd_inside_member_data_rejected(tmp_path):
    # A record inside member data that does parse (its central directory lies
    # before it) is still a second EOCD that a parser could latch onto.
    members = dict(_WHL_MEMBERS)
    members["pkg/data.bin"] = b"PK\x05\x06" + b"\x00" * 18
    archive = tmp_path / "member-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip(members))

    with pytest.raises(ValueError, match="parser anomaly"):
        safe_extract(str(archive), str(tmp_path / "out"))


def test_eocd_with_bogus_offset_inside_member_data_rejected(tmp_path):
    # A crafted record inside a stored member can set its central directory
    # offset field to garbage: zipfile still reads the directory at the record's
    # position minus its size field, so the record must still count.
    first, member = "pkg/__init__.py", "pkg/data.bin"
    base = (30 + len(first)) + (30 + len(member))
    name, data = b"pkg/hidden.py", b"print('hidden')\n"
    crc = binascii.crc32(data) & 0xFFFFFFFF
    sizes = (crc, len(data), len(data), len(name), 0)
    local = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0x21, *sizes)
        + name
        + data
    )
    cd_size = 46 + len(name)
    cd_offset_field = 0x7FFFFFFF
    eocd_pos = base + len(local) + cd_size
    shift = eocd_pos - cd_size - cd_offset_field
    central = b"PK\x01\x02" + struct.pack(
        "<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0x21, *sizes, 0, 0, 0, 0, base - shift
    )
    eocd = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, 1, 1, cd_size, cd_offset_field, 0
    )
    archive = tmp_path / "bogus-offset-eocd-1.0-py3-none-any.whl"
    archive.write_bytes(_build_zip({first: b"", member: local + central + name + eocd}))

    with zipfile.ZipFile(str(archive)) as zf:
        assert zf.namelist() == [first, member]
    with zipfile.ZipFile(io.BytesIO(archive.read_bytes()[: eocd_pos + 22])) as zf:
        assert zf.namelist() == ["pkg/hidden.py"]

    with pytest.raises(ValueError, match="parser anomaly"):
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
