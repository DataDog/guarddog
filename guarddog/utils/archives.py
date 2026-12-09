import logging
import os
import pathlib
import stat
import struct
import zipfile

import tarsafe  # type: ignore

from guarddog.utils.config import (
    MAX_UNCOMPRESSED_SIZE,
    MAX_COMPRESSION_RATIO,
    MAX_FILE_COUNT,
)

log = logging.getLogger("guarddog")


def is_supported_archive(path: str) -> bool:
    """
    Decide whether a file contains a supported archive based on its
    file extension.

    Args:
        path (str): The local filesystem path to examine

    Returns:
        bool: Represents the decision reached for the file

    """

    def is_tar_archive(path: str) -> bool:
        tar_exts = [".bz2", ".bzip2", ".gz", ".gzip", ".tgz", ".xz"]

        return any(path.endswith(ext) for ext in tar_exts)

    def is_zip_archive(path: str) -> bool:
        return any(path.endswith(ext) for ext in [".zip", ".whl", ".egg"])

    return is_tar_archive(path) or is_zip_archive(path)


_ZIP_LOCAL_FILE_HEADER = b"PK\x03\x04"
_ZIP_EOCD_RECORD = b"PK\x05\x06"
_ZIP_CENTRAL_DIRECTORY = b"PK\x01\x02"
_ZIP_EOCD_SIZE = 22


def _count_local_file_headers(path: str, known_sizes: dict[int, int]) -> int:
    """
    Count members by walking the ZIP local file headers, independent of the
    End-Of-Central-Directory record and central directory that zipfile trusts.

    Each header's compressed size is used to seek over its payload rather than
    scanning for the next signature (which would false-positive on compressed
    bytes). When a header defers its size to a data descriptor (general-purpose
    bit 3) or a ZIP64 marker, the size already known from the central directory
    at that offset is used instead -- the central directory always carries the
    final size, even for entries streamed with a data descriptor -- so the walk
    keeps following members (skipping the trailing data descriptor too) instead
    of stopping there. Only stops (undercounting, never overcounting) if no
    central-directory size is known for that offset.
    """
    count = 0
    with open(path, "rb") as f:
        while True:
            offset = f.tell()
            header = f.read(30)
            if len(header) < 30 or header[:4] != _ZIP_LOCAL_FILE_HEADER:
                break
            # A valid signature means we have positively found a member; count it
            # before deciding whether the next one can be followed.
            count += 1
            _, flags, _, _, _, _, compressed_size, _, name_len, extra_len = (
                struct.unpack("<HHHHHIIIHH", header[4:30])
            )
            uses_data_descriptor = bool(flags & 0x08) and compressed_size == 0
            if uses_data_descriptor or compressed_size == 0xFFFFFFFF:
                known = known_sizes.get(offset)
                if known is None:
                    break
                compressed_size = known
            f.seek(name_len + extra_len + compressed_size, os.SEEK_CUR)
            if uses_data_descriptor:
                # The payload is followed by a data descriptor: crc32 + sizes
                # (12 bytes), optionally prefixed with a PK\x07\x08 signature
                # (16 bytes total). Skip it so the next real header can be found.
                marker = f.read(4)
                f.seek(12 if marker == b"PK\x07\x08" else 8, os.SEEK_CUR)
    return count


def _member_data_ranges(f, members: list[zipfile.ZipInfo]) -> list[tuple[int, int]]:
    """
    Return the (start, end) file offsets of each member's compressed data, as
    described by the central directory and the member's local file header.
    """
    ranges = []
    for info in members:
        f.seek(info.header_offset)
        header = f.read(30)
        if len(header) < 30 or header[:4] != _ZIP_LOCAL_FILE_HEADER:
            continue
        name_len, extra_len = struct.unpack("<HH", header[26:30])
        start = info.header_offset + 30 + name_len + extra_len
        ranges.append((start, start + info.compress_size))
    return ranges


def _could_be_eocd(data: bytes, pos: int) -> bool:
    """
    Report whether the EOCD signature at ``pos`` starts a record that a parser
    could follow. Readers find the central directory either at the record's
    offset field or at ``pos`` minus its size field (CPython's zipfile does the
    latter), so the record is usable if a central directory header sits at
    either place. A record for an empty archive (size 0) and ZIP64 markers,
    which defer the real values to a ZIP64 record, are always counted.
    """
    record = data[pos : pos + _ZIP_EOCD_SIZE]
    if len(record) < _ZIP_EOCD_SIZE:
        return False
    cd_size, cd_offset = struct.unpack("<II", record[12:20])
    if cd_size == 0 or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        return True
    for cd_start in (cd_offset, pos - cd_size):
        if 0 <= cd_start and data[cd_start : cd_start + 4] == _ZIP_CENTRAL_DIRECTORY:
            return True
    return False


def _count_eocd_records(f, members: list[zipfile.ZipInfo]) -> int:
    """
    Count the End-Of-Central-Directory records in the archive.

    Compressed member data can contain the 4-byte EOCD signature by chance
    (large wheels such as torch do), so a signature inside a member's data only
    counts if a central directory header sits where a reader would look for it.
    """
    data_ranges = _member_data_ranges(f, members)
    f.seek(0)
    data = f.read()
    count = 0
    pos = data.find(_ZIP_EOCD_RECORD)
    while pos != -1:
        in_member_data = any(
            start <= pos and pos + len(_ZIP_EOCD_RECORD) <= end
            for start, end in data_ranges
        )
        if not in_member_data or _could_be_eocd(data, pos):
            count += 1
        pos = data.find(_ZIP_EOCD_RECORD, pos + 1)
    return count


def _assert_zip_fully_enumerated(
    source_archive: str, members: list[zipfile.ZipInfo]
) -> None:
    """
    Guard against ZIP parser-differential evasion: an End-Of-Central-Directory
    record with size-of-central-directory set to 0 (or similar) makes zipfile
    read an empty archive while installers still unpack the payload from the
    local file headers. Raises if the local file headers expose more members
    than zipfile enumerated from the central directory, or if a second EOCD
    record is present (which can redirect naive parsers to a different central
    directory than the one validated here).

    See https://github.com/DataDog/guarddog/issues/780 and the ZIP
    parser-differential class described in USENIX Security 2025, "My ZIP isn't
    your ZIP".
    """
    with open(source_archive, "rb") as f:
        if _count_eocd_records(f, members) > 1:
            raise ValueError(
                "archive parser anomaly: multiple End-Of-Central-Directory records "
                "(possible scan evasion via duplicate EOCD)"
            )

    known_sizes = {info.header_offset: info.compress_size for info in members}
    walked = _count_local_file_headers(source_archive, known_sizes)
    if walked > len(members):
        raise ValueError(
            f"archive parser anomaly: {walked} ZIP local file headers but zipfile "
            f"enumerates {len(members)} members from the central directory "
            f"(possible scan evasion via EOCD size/offset differential)"
        )


def safe_extract(
    source_archive: str,
    target_directory: str,
    zip_password: bytes | None = None,
) -> None:
    """
    safe_extract safely extracts archives to a target directory.

    This function does not clean up the original archive and does not
    create the target directory if it does not exist.  It also assumes
    the source archive argument is a path to a regular file on the
    local filesystem.

    @param source_archive:      The archive to extract
    @param target_directory:    The directory where to extract the archive to
    @param zip_password:        Optional password for encrypted ZIP archives. Tar
                                archives have no native password support; passing
                                a password alongside a tar archive raises ValueError.
    @raise ValueError           If the archive type is unsupported or exceeds safety limits

    """

    def _check_compression_bomb(
        file_count: int,
        total_size: int,
        archive_size: int,
    ) -> None:
        """
        Checks for compression bombs and file descriptor exhaustion attacks.

        @param file_count: Number of files in the archive
        @param total_size: Total uncompressed size in bytes
        @param archive_size: Compressed archive size in bytes
        @raise ValueError: If any safety limit is exceeded
        """
        if file_count > MAX_FILE_COUNT:
            raise ValueError(
                f"Archive contains {file_count} files, exceeding maximum allowed "
                f"count ({MAX_FILE_COUNT}). Possible file descriptor exhaustion attack."
            )

        if total_size > MAX_UNCOMPRESSED_SIZE:
            raise ValueError(
                f"Archive uncompressed size ({total_size} bytes) exceeds maximum allowed "
                f"size ({MAX_UNCOMPRESSED_SIZE} bytes). Possible compression bomb."
            )

        if archive_size > 0:
            compression_ratio = total_size / archive_size
            if compression_ratio > MAX_COMPRESSION_RATIO:
                raise ValueError(
                    f"Archive compression ratio ({compression_ratio:.1f}:1) exceeds maximum "
                    f"allowed ratio ({MAX_COMPRESSION_RATIO}:1). Possible compression bomb."
                )

    def _is_unsafe_symlink(
        zip_info: zipfile.ZipInfo, zip_file: zipfile.ZipFile
    ) -> bool:
        """
        Check if a zip entry is a symlink pointing outside the target directory.

        Follows the same logic as tarsafe: reads the symlink target and checks if
        the resolved path would be outside the extraction directory.

        @param zip_info: The ZipInfo object to check
        @param zip_file: The ZipFile object to read the symlink target
        @return: True if the symlink is unsafe, False otherwise
        """
        # Check if this is a symlink
        # external_attr stores Unix file mode in upper 16 bits
        attr = zip_info.external_attr >> 16
        # Mask with 0o170000 to get just the file type bits
        # 0o120000 = symbolic link
        if (attr & 0o170000) != 0o120000:
            return False

        linkname = zip_file.read(zip_info, pwd=zip_password).decode("utf-8")

        symlink_file = pathlib.Path(
            os.path.normpath(os.path.join(target_directory, linkname))
        )
        if not os.path.abspath(os.path.join(target_directory, symlink_file)).startswith(
            target_directory
        ):
            return True

        return False

    def _is_device(zip_info: zipfile.ZipInfo) -> bool:
        """
        Check if a zip entry is a device file (character or block device).

        @param zip_info: The ZipInfo object to check
        @return: True if this is a device file, False otherwise
        """
        # external_attr stores Unix file mode in upper 16 bits
        # Mask with 0o170000 to get just the file type bits
        attr = zip_info.external_attr >> 16
        file_type = attr & 0o170000
        # Check for character device (0o020000) or block device (0o060000)
        return file_type == 0o020000 or file_type == 0o060000

    log.debug(f"Extracting archive {source_archive} to directory {target_directory}")

    archive_size = os.path.getsize(source_archive)

    if tarsafe.is_tarfile(source_archive):
        if zip_password is not None:
            raise ValueError(
                "--zip-password is only supported for ZIP archives "
                "(.zip, .whl, .egg); tar archives have no native password support"
            )

        def add_exec(path):
            st = os.stat(path)
            os.chmod(path, st.st_mode | stat.S_IXUSR)

        def add_read(path):
            st = os.stat(path)
            os.chmod(path, st.st_mode | stat.S_IREAD)

        def recurse_add_perms(path):
            add_exec(path)
            for root, dirs, files in os.walk(path):
                for d in dirs:
                    add_exec(os.path.join(root, d))
                for f in files:
                    add_read(os.path.join(root, f))

        # Check uncompressed size for tar archives by inspecting members
        with tarsafe.open(source_archive) as tar:
            members = [member for member in tar.getmembers() if member.isfile()]
            file_count = len(members)
            total_size = sum(member.size for member in members)

            _check_compression_bomb(file_count, total_size, archive_size)

        tarsafe.open(source_archive).extractall(target_directory)
        recurse_add_perms(target_directory)

    elif zipfile.is_zipfile(source_archive):
        with zipfile.ZipFile(source_archive, "r") as zip_file:
            members = zip_file.infolist()

            # Reject archives where the central directory zipfile reads hides
            # members that are still present as local file headers (and unpacked
            # by installers). Otherwise such an archive scans as if it were empty.
            _assert_zip_fully_enumerated(source_archive, members)

            # Check uncompressed size for zip archives
            files = [info for info in members if not info.is_dir()]
            file_count = len(files)
            total_size = sum(info.file_size for info in files)

            _check_compression_bomb(file_count, total_size, archive_size)

            # Validate and extract each file safely
            for member in zip_file.infolist():
                # Check for unsafe symlinks (zip don't supports hardlinks)
                if _is_unsafe_symlink(member, zip_file):
                    # we avoid unsafe files extraction but scan the rest of the package
                    log.warning(
                        f"Archived file {member.filename} is an unsafe symlink. Skipping extraction"
                    )
                    continue

                # Check for device files
                if _is_device(member):
                    # we avoid unsafe files extraction but scan the rest of the package
                    log.warning(
                        f"Archived file {member.filename} is a device file type. Skipping extraction"
                    )
                    continue

                # Extract file safely using zip.extract which handles path sanitization
                is_encrypted = bool(member.flag_bits & 0x1)
                if is_encrypted and zip_password is None:
                    raise RuntimeError(
                        f"{member.filename}: password required for encrypted ZIP "
                        f"(pass --zip-password)"
                    )
                try:
                    zip_file.extract(member, path=target_directory, pwd=zip_password)
                except RuntimeError:
                    if is_encrypted:
                        raise RuntimeError(
                            f"{member.filename}: Bad password for encrypted ZIP"
                        ) from None
                    raise
    else:
        # Detection is content-based (tarsafe.is_tarfile / zipfile.is_zipfile),
        # not extension-based: reaching here means the bytes were not recognized
        # as a tar or zip, or could not be read.
        raise ValueError(
            f"unsupported or unreadable archive (not a valid tar or zip): {source_archive}"
        )
