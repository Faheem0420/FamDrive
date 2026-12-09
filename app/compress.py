"""Transparent, SHA-256-verified lossless compression engine (FMC1 + seekable O(1)-RAM FMC2)."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import struct
import tempfile
import threading
import zlib

from .fs_utils import (
    DEFAULT_MIN_FREE_BYTES,
    FMC_EXT,
    PATH_RESERVE_LOCK,
    check_free_disk_space,
    is_link_or_junction,
    retry_win_lock,
    sanitize_name,
    strip_fmc_suffixes,
)

try:
    import zstandard as zstd
except ImportError:
    zstd = None

try:
    import imagecodecs
except ImportError:
    imagecodecs = None

FMC1_MAGIC = b"FMC1"
HEADER1_STRUCT = struct.Struct(">4sBQ32s")

FMC2_MAGIC = b"FMC2"
HEADER2_STRUCT = struct.Struct(">4sBBHQ32s")

ALGO_ZLIB = 1
ALGO_ZSTD = 2
ALGO_ZSTD_SEEKABLE = 3
ALGO_JXL_JPEG = 4

SEEKABLE_SKIP_MAGIC = 0x184D2A5E
SEEKABLE_FOOTER_MAGIC = 0x8F92EAB1

FRAME_SIZE = 1024 * 1024  # 1 MiB independent seekable frames
MIN_COMPRESS_SIZE = 1024
MIN_SAVINGS_RATIO = 0.95
MAX_DECOMPRESS_BYTES = 256 * 1024 * 1024

JXL_MIN_SIZE = 16 * 1024
JXL_MAX_SIZE = 50 * 1024 * 1024
_JXL_SEM = threading.Semaphore(1)
_OPTIMIZE_LOCK = threading.Lock()

SKIP_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic",
    ".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v",
    ".mp3", ".aac", ".ogg", ".opus", ".flac", ".m4a",
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".br",
    ".woff2", ".jar", ".apk", ".dmg", ".deb", ".rpm",
    FMC_EXT,
}


def default_engine_name() -> str:
    return "zstd-seek" if zstd is not None else "zlib"


def is_fmc_path(path: Path) -> bool:
    return path.name.lower().endswith(FMC_EXT)


def logical_name(path: Path) -> str:
    name = path.name
    while name.lower().endswith(FMC_EXT):
        name = name[:-len(FMC_EXT)]
    return name or "file"


def _is_jpeg_name(filename: str) -> bool:
    return Path(filename).suffix.lower() in (".jpg", ".jpeg")


def should_try_compress(filename: str, size: int) -> bool:
    if size < MIN_COMPRESS_SIZE:
        return False
    if _is_jpeg_name(filename) and imagecodecs is not None:
        return JXL_MIN_SIZE <= size <= JXL_MAX_SIZE
    ext = Path(filename).suffix.lower()
    return ext not in SKIP_EXTS


def _choose_zstd_level(orig_size: int) -> int:
    if orig_size < 1024 * 1024:
        return 6
    if orig_size <= 100 * 1024 * 1024:
        return 3
    return 1


def _looks_already_compressed(head: bytes) -> bool:
    if head.startswith((b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a", b"\x1f\x8b", b"(\xb5/\xfd", b"\xfd7zXZ\x00", b"7z\xbc\xaf'\x1c")):
        return True
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return True
    return False


def probe_compressible_bytes(sample: bytes) -> bool:
    if len(sample) < 64:
        return True
    if zstd is not None:
        out = zstd.ZstdCompressor(level=-3).compress(sample)
    else:
        out = zlib.compress(sample, level=1)
    return len(out) < len(sample) * MIN_SAVINGS_RATIO


def probe_compressible_file(path: Path, total_size: int) -> bool:
    """Sub-millisecond multi-offset trial probe on files > 128 KB."""
    with path.open("rb") as f:
        head = f.read(32 * 1024)
        if _looks_already_compressed(head):
            return False
        if total_size <= 128 * 1024:
            return True
        slices = [head]
        if total_size > 96 * 1024:
            f.seek(total_size // 2)
            slices.append(f.read(32 * 1024))
            f.seek(max(0, total_size - 32 * 1024))
            slices.append(f.read(32 * 1024))
        return probe_compressible_bytes(b"".join(slices))


def read_fmc_header(path: Path) -> dict:
    """Read FMC1 or FMC2 header in O(1) without decompressing payload."""
    disk_size = path.stat().st_size
    with path.open("rb") as f:
        hdr = f.read(HEADER2_STRUCT.size)
    if len(hdr) < HEADER1_STRUCT.size:
        raise ValueError("Truncated .fmc header")
    magic = hdr[:4]
    if magic == FMC1_MAGIC:
        _, algo_id, orig_size, sha_bytes = HEADER1_STRUCT.unpack(hdr[:HEADER1_STRUCT.size])
        hdr_size = HEADER1_STRUCT.size
    elif magic == FMC2_MAGIC:
        if len(hdr) < HEADER2_STRUCT.size:
            raise ValueError("Truncated FMC2 header")
        _, algo_id, _flags, _res, orig_size, sha_bytes = HEADER2_STRUCT.unpack(hdr)
        hdr_size = HEADER2_STRUCT.size
    else:
        raise ValueError("Invalid .fmc magic header")

    algo_map = {
        ALGO_ZLIB: "zlib",
        ALGO_ZSTD: "zstd",
        ALGO_ZSTD_SEEKABLE: "zstd-seek",
        ALGO_JXL_JPEG: "jxl-jpeg",
    }
    algo_name = algo_map.get(algo_id, "unknown")
    saved_bytes = max(0, orig_size - disk_size)
    saved_pct = round((saved_bytes / orig_size) * 100.0, 1) if orig_size > 0 else 0.0
    return {
        "magic": magic.decode("ascii"),
        "header_size": hdr_size,
        "algo_id": algo_id,
        "algo": algo_name,
        "original_size": orig_size,
        "disk_size": disk_size,
        "saved_bytes": saved_bytes,
        "saved_pct": saved_pct,
        "sha256_hex": sha_bytes.hex(),
    }


def _try_jxl_jpeg(raw: bytes) -> tuple[bytes, bool, dict]:
    if imagecodecs is None or not (JXL_MIN_SIZE <= len(raw) <= JXL_MAX_SIZE):
        return raw, False, {"algo": None, "original_size": len(raw), "disk_size": len(raw)}
    orig_size = len(raw)
    orig_sha = hashlib.sha256(raw).digest()
    try:
        with _JXL_SEM:
            jxl_bytes = imagecodecs.jpegxl_encode_jpeg(raw, usecontainer=True, numthreads=1)
            framed = HEADER2_STRUCT.pack(FMC2_MAGIC, ALGO_JXL_JPEG, 0, 0, orig_size, orig_sha) + jxl_bytes
            if len(framed) >= orig_size * MIN_SAVINGS_RATIO:
                return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}
            restored = imagecodecs.jpegxl_decode_jpeg(jxl_bytes, numthreads=1)
        if len(restored) != orig_size or hashlib.sha256(restored).digest() != orig_sha:
            return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}
        return framed, True, {"algo": "jxl-jpeg", "original_size": orig_size, "disk_size": len(framed)}
    except Exception:
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}


def _pack_seek_table_frame(entries: list[tuple[int, int]]) -> bytes:
    entries_bytes = b"".join(struct.pack("<II", csz, rsz) for csz, rsz in entries)
    footer = struct.pack("<IBI", len(entries), 0, SEEKABLE_FOOTER_MAGIC)
    payload = entries_bytes + footer
    return struct.pack("<II", SEEKABLE_SKIP_MAGIC, len(payload)) + payload


def compress_bytes(raw: bytes, filename: str, force: bool = False) -> tuple[bytes, bool, dict]:
    """Compress `raw` into FMC2 format if beneficial; returns (output_bytes, did_compress, info)."""
    orig_size = len(raw)
    if not force and not should_try_compress(filename, orig_size):
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    if _is_jpeg_name(filename):
        return _try_jxl_jpeg(raw)

    if _looks_already_compressed(raw[:32]):
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    if orig_size > 128 * 1024:
        sample = raw[:32768] + raw[orig_size // 2:orig_size // 2 + 32768] + raw[max(0, orig_size - 32768):]
        if not probe_compressible_bytes(sample):
            return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    sha_bytes = hashlib.sha256(raw).digest()
    if zstd is not None:
        level = _choose_zstd_level(orig_size)
        cctx = zstd.ZstdCompressor(level=level, write_checksum=True)
        entries: list[tuple[int, int]] = []
        frames: list[bytes] = []
        for offset in range(0, orig_size, FRAME_SIZE):
            block = raw[offset:offset + FRAME_SIZE]
            comp = cctx.compress(block)
            entries.append((len(comp), len(block)))
            frames.append(comp)
        seek_frame = _pack_seek_table_frame(entries)
        framed = (
            HEADER2_STRUCT.pack(FMC2_MAGIC, ALGO_ZSTD_SEEKABLE, 0, 0, orig_size, sha_bytes)
            + b"".join(frames)
            + seek_frame
        )
        algo_name = "zstd-seek"
    else:
        payload = zlib.compress(raw, level=6)
        framed = HEADER2_STRUCT.pack(FMC2_MAGIC, ALGO_ZLIB, 0, 0, orig_size, sha_bytes) + payload
        algo_name = "zlib"

    if orig_size == 0 or len(framed) >= orig_size * MIN_SAVINGS_RATIO:
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    return framed, True, {"algo": algo_name, "original_size": orig_size, "disk_size": len(framed)}


def compress_stream_to_fmc(chunk_iter, total_size: int, fmc_tmp_path: Path, filename: str) -> tuple[bool, dict]:
    """Stream chunks in O(1) RAM into an FMC2 seekable Zstd file at `fmc_tmp_path`."""
    if zstd is None or _is_jpeg_name(filename) or not should_try_compress(filename, total_size):
        return False, {"algo": None, "original_size": total_size, "disk_size": total_size}

    level = _choose_zstd_level(total_size)
    cctx = zstd.ZstdCompressor(level=level, write_checksum=True)
    sha = hashlib.sha256()
    entries: list[tuple[int, int]] = []
    pending = bytearray()
    orig_written = 0
    comp_written = HEADER2_STRUCT.size

    with fmc_tmp_path.open("wb") as out_f:
        out_f.write(b"\x00" * HEADER2_STRUCT.size)
        for chunk in chunk_iter:
            if not chunk:
                continue
            sha.update(chunk)
            orig_written += len(chunk)
            pending.extend(chunk)
            while len(pending) >= FRAME_SIZE:
                block = bytes(pending[:FRAME_SIZE])
                del pending[:FRAME_SIZE]
                comp = cctx.compress(block)
                out_f.write(comp)
                entries.append((len(comp), len(block)))
                comp_written += len(comp)

        if pending:
            block = bytes(pending)
            pending.clear()
            comp = cctx.compress(block)
            out_f.write(comp)
            entries.append((len(comp), len(block)))
            comp_written += len(comp)

        seek_frame = _pack_seek_table_frame(entries)
        out_f.write(seek_frame)
        comp_written += len(seek_frame)

        if orig_written == 0 or comp_written >= orig_written * MIN_SAVINGS_RATIO:
            return False, {"algo": None, "original_size": orig_written, "disk_size": orig_written}

        out_f.seek(0)
        out_f.write(HEADER2_STRUCT.pack(FMC2_MAGIC, ALGO_ZSTD_SEEKABLE, 0, 0, orig_written, sha.digest()))

    return True, {"algo": "zstd-seek", "original_size": orig_written, "disk_size": comp_written}


def read_fmc_seek_table(path: Path) -> tuple[dict, list[tuple[int, int, int, int]]]:
    """Return (header_dict, [(logical_start, logical_end_excl, phys_offset, comp_size), ...])."""
    hdr = read_fmc_header(path)
    if hdr["algo_id"] != ALGO_ZSTD_SEEKABLE:
        raise ValueError("File is not seekable Zstd")
    disk_size = hdr["disk_size"]
    if disk_size < hdr["header_size"] + 17:
        raise ValueError("Corrupt seekable .fmc file")

    with path.open("rb") as f:
        f.seek(disk_size - 9)
        num_frames, flags, footer_magic = struct.unpack("<IBI", f.read(9))
        if footer_magic != SEEKABLE_FOOTER_MAGIC:
            raise ValueError("Invalid seek table footer")
        entry_size = 12 if (flags & 0x80) else 8
        table_payload_len = num_frames * entry_size + 9
        skip_start = disk_size - table_payload_len - 8
        if skip_start < hdr["header_size"]:
            raise ValueError("Invalid seek table offset")
        f.seek(skip_start)
        skip_magic, skip_len = struct.unpack("<II", f.read(8))
        if skip_magic != SEEKABLE_SKIP_MAGIC or skip_len != table_payload_len:
            raise ValueError("Invalid seek table frame")
        entries_raw = f.read(num_frames * entry_size)

    spans: list[tuple[int, int, int, int]] = []
    log_pos = 0
    phys_pos = hdr["header_size"]
    for i in range(num_frames):
        off = i * entry_size
        comp_sz, raw_sz = struct.unpack_from("<II", entries_raw, off)
        if raw_sz > FRAME_SIZE or phys_pos + comp_sz > skip_start:
            raise ValueError("Corrupt seek table span")
        spans.append((log_pos, log_pos + raw_sz, phys_pos, comp_sz))
        log_pos += raw_sz
        phys_pos += comp_sz

    if log_pos != hdr["original_size"]:
        raise ValueError("Seek table size does not match header")
    return hdr, spans


def iter_fmc_range(path: Path, start: int, end: int, spans: list[tuple[int, int, int, int]] | None = None):
    """Stream decompressed bytes for inclusive range [start, end] in O(1) RAM."""
    hdr = read_fmc_header(path)
    orig_size = hdr["original_size"]
    if orig_size == 0:
        return
    if start < 0 or end < start or end >= orig_size:
        raise ValueError("Byte range out of bounds")

    if hdr["algo_id"] == ALGO_ZSTD_SEEKABLE:
        if zstd is None:
            raise ValueError("zstandard package is required to read this .fmc file")
        if spans is None:
            _, spans = read_fmc_seek_table(path)
        dctx = zstd.ZstdDecompressor()
        full_read = (start == 0 and end == orig_size - 1)
        sha = hashlib.sha256() if full_read else None

        with path.open("rb") as f:
            for log_s, log_e, phys_off, comp_sz in spans:
                if log_e <= start:
                    continue
                if log_s > end:
                    break
                f.seek(phys_off)
                comp_frame = f.read(comp_sz)
                raw_frame = dctx.decompress(comp_frame, max_output_size=FRAME_SIZE + 1)
                if len(raw_frame) != (log_e - log_s):
                    raise ValueError("Lossless integrity check failed: frame size mismatch")
                if sha is not None:
                    sha.update(raw_frame)
                s_off = max(0, start - log_s)
                e_off = min(len(raw_frame), end - log_s + 1)
                yield raw_frame[s_off:e_off]

        if sha is not None and sha.hexdigest() != hdr["sha256_hex"]:
            raise ValueError("Lossless integrity check failed: SHA-256 mismatch")
        return

    for chunk in iter_fmc_stream(path, hdr):
        # Legacy single-stream slicing
        if start == 0 and end == orig_size - 1:
            yield chunk
        else:
            break
    else:
        return
    plain = decompress_file(path)
    yield plain[start:end + 1]


def iter_fmc_stream(path: Path, hdr: dict | None = None):
    """Stream full legacy Zstd/Zlib/JXL `.fmc` decompression in O(1) RAM."""
    if hdr is None:
        hdr = read_fmc_header(path)
    algo_id = hdr["algo_id"]
    orig_size = hdr["original_size"]
    if algo_id == ALGO_ZSTD_SEEKABLE:
        if orig_size > 0:
            yield from iter_fmc_range(path, 0, orig_size - 1)
        return
    if orig_size > MAX_DECOMPRESS_BYTES:
        raise ValueError("Compressed file exceeds safe in-memory decompression limit")
    if algo_id == ALGO_JXL_JPEG:
        yield decompress_file(path)
        return

    sha = hashlib.sha256()
    emitted = 0
    with path.open("rb") as f:
        f.seek(hdr["header_size"])
        if algo_id == ALGO_ZSTD:
            if zstd is None:
                raise ValueError("zstandard package is required to read this .fmc file")
            with zstd.ZstdDecompressor().stream_reader(f) as reader:
                while True:
                    chunk = reader.read(256 * 1024)
                    if not chunk:
                        break
                    emitted += len(chunk)
                    if emitted > orig_size:
                        raise ValueError("Lossless integrity check failed: size mismatch")
                    sha.update(chunk)
                    yield chunk
        elif algo_id == ALGO_ZLIB:
            dobj = zlib.decompressobj()
            while True:
                raw_in = f.read(256 * 1024)
                if not raw_in:
                    break
                rem = max(1, orig_size - emitted + 1)
                chunk = dobj.decompress(raw_in, max_length=rem)
                if dobj.unconsumed_tail:
                    raise ValueError("Lossless integrity check failed: size mismatch")
                if chunk:
                    emitted += len(chunk)
                    if emitted > orig_size:
                        raise ValueError("Lossless integrity check failed: size mismatch")
                    sha.update(chunk)
                    yield chunk
            if not dobj.eof:
                raise ValueError("Corrupt zlib payload")
            tail = dobj.flush()
            if tail:
                emitted += len(tail)
                sha.update(tail)
                yield tail
        else:
            raise ValueError(f"Unsupported compression algorithm ID: {algo_id}")

    if emitted != orig_size:
        raise ValueError("Lossless integrity check failed: size mismatch")
    if sha.hexdigest() != hdr["sha256_hex"]:
        raise ValueError("Lossless integrity check failed: SHA-256 mismatch")


def decompress_bytes(framed: bytes) -> bytes:
    """Decompress FMC1/FMC2 payload with anti-bomb limits and SHA-256 verification."""
    if len(framed) < HEADER1_STRUCT.size:
        raise ValueError("Corrupt .fmc file: header too short")
    magic = framed[:4]
    if magic == FMC1_MAGIC:
        _, algo_id, orig_size, expected_sha = HEADER1_STRUCT.unpack(framed[:HEADER1_STRUCT.size])
        payload = framed[HEADER1_STRUCT.size:]
    elif magic == FMC2_MAGIC:
        if len(framed) < HEADER2_STRUCT.size:
            raise ValueError("Corrupt FMC2 file: header too short")
        _, algo_id, _flags, _res, orig_size, expected_sha = HEADER2_STRUCT.unpack(framed[:HEADER2_STRUCT.size])
        payload = framed[HEADER2_STRUCT.size:]
    else:
        raise ValueError("Invalid .fmc magic header")

    if orig_size > MAX_DECOMPRESS_BYTES:
        raise ValueError("Compressed file exceeds safe in-memory decompression limit")

    if algo_id == ALGO_JXL_JPEG:
        if imagecodecs is None:
            raise ValueError("imagecodecs package is required to read this .fmc JPEG")
        try:
            plain = imagecodecs.jpegxl_decode_jpeg(payload, numthreads=1)
        except Exception as exc:
            raise ValueError(f"Corrupt JXL JPEG payload: {exc}") from exc
    elif algo_id in (ALGO_ZSTD, ALGO_ZSTD_SEEKABLE):
        if zstd is None:
            raise ValueError("zstandard package is required to read this .fmc file")
        try:
            with zstd.ZstdDecompressor().stream_reader(io.BytesIO(payload)) as reader:
                plain = reader.read(orig_size + 1)
        except Exception as exc:
            raise ValueError(f"Corrupt zstd payload: {exc}") from exc
    elif algo_id == ALGO_ZLIB:
        try:
            dobj = zlib.decompressobj()
            plain = dobj.decompress(payload, max_length=orig_size + 1)
            if dobj.unconsumed_tail or not dobj.eof:
                raise ValueError("Lossless integrity check failed: size mismatch")
        except zlib.error as exc:
            raise ValueError(f"Corrupt zlib payload: {exc}") from exc
    else:
        raise ValueError(f"Unsupported compression algorithm ID: {algo_id}")

    if len(plain) != orig_size:
        raise ValueError("Lossless integrity check failed: size mismatch")
    if hashlib.sha256(plain).digest() != expected_sha:
        raise ValueError("Lossless integrity check failed: SHA-256 mismatch")
    return plain


def decompress_file(path: Path) -> bytes:
    hdr = read_fmc_header(path)
    if hdr["algo_id"] == ALGO_ZSTD_SEEKABLE:
        if hdr["original_size"] > MAX_DECOMPRESS_BYTES:
            raise ValueError("Compressed file exceeds safe in-memory decompression limit")
        return b"".join(iter_fmc_range(path, 0, max(0, hdr["original_size"] - 1)))
    return decompress_bytes(path.read_bytes())


def _unique_logical_base(directory: Path, filename: str) -> Path:
    clean = sanitize_name(filename)
    candidate = directory / clean
    if not candidate.exists() and not candidate.with_name(candidate.name + FMC_EXT).exists():
        return candidate
    stem = Path(clean).stem
    suffix = Path(clean).suffix
    idx = 1
    while True:
        alt = directory / f"{stem} ({idx}){suffix}"
        if not alt.exists() and not alt.with_name(alt.name + FMC_EXT).exists():
            return alt
        idx += 1


def write_maybe_compressed(directory: Path, filename: str, raw: bytes, enabled: bool = True) -> Path:
    """Write `raw` atomically to `directory`, storing `.fmc` if lossless compression saves >=5%."""
    clean = sanitize_name(filename)
    if enabled:
        out_bytes, did_compress, _ = compress_bytes(raw, clean)
    else:
        out_bytes, did_compress = raw, False

    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".wmc_", suffix=".famtmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.write_bytes(out_bytes)
        with PATH_RESERVE_LOCK:
            base_path = _unique_logical_base(directory, clean)
            final_path = base_path.with_name(base_path.name + FMC_EXT) if did_compress else base_path
            tmp_path.replace(final_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return final_path


def write_maybe_compressed_from_file(
    directory: Path,
    filename: str,
    src_tmp_path: Path,
    total_size: int,
    enabled: bool = True,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> Path:
    """Move/compress `src_tmp_path` into `directory` in O(1) RAM without full-file buffering."""
    clean = sanitize_name(filename)
    check_free_disk_space(directory, total_size, min_free_bytes)

    tmp_fmc: Path | None = None
    did_compress = False

    if enabled and should_try_compress(clean, total_size):
        if _is_jpeg_name(clean):
            raw = src_tmp_path.read_bytes()
            framed, did_jxl, _ = compress_bytes(raw, clean)
            if did_jxl:
                fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".fmc_", suffix=".famtmp")
                os.close(fd)
                tmp_fmc = Path(tmp_name)
                try:
                    tmp_fmc.write_bytes(framed)
                    did_compress = True
                except Exception:
                    if tmp_fmc.exists():
                        tmp_fmc.unlink()
                    raise
        elif probe_compressible_file(src_tmp_path, total_size):
            fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".fmc_", suffix=".famtmp")
            os.close(fd)
            tmp_fmc = Path(tmp_name)
            try:
                did_stream, _ = compress_stream_to_fmc(
                    _iter_file_chunks(src_tmp_path), total_size, tmp_fmc, clean
                )
                if did_stream:
                    did_compress = True
                else:
                    if tmp_fmc.exists():
                        tmp_fmc.unlink()
                    tmp_fmc = None
            except Exception:
                if tmp_fmc.exists():
                    tmp_fmc.unlink()
                raise

    try:
        with PATH_RESERVE_LOCK:
            base_path = _unique_logical_base(directory, clean)
            if did_compress and tmp_fmc is not None:
                final_path = base_path.with_name(base_path.name + FMC_EXT)
                tmp_fmc.replace(final_path)
            else:
                final_path = base_path
                try:
                    src_tmp_path.replace(final_path)
                except OSError:
                    shutil.move(str(src_tmp_path), str(final_path))
    except Exception:
        if tmp_fmc is not None and tmp_fmc.exists():
            tmp_fmc.unlink()
        raise

    if src_tmp_path.exists():
        try:
            src_tmp_path.unlink()
        except OSError:
            pass
    return final_path


def _iter_file_chunks(path: Path, chunk_size: int = FRAME_SIZE):
    with path.open("rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            yield buf


def compress_existing_files(storage_dir: Path, min_free_bytes: int = DEFAULT_MIN_FREE_BYTES) -> dict:
    """Retroactively compress existing uncompressed compressible files safely under lock."""
    if not _OPTIMIZE_LOCK.acquire(blocking=False):
        raise FileExistsError("Compression optimization is already running")
    try:
        root = storage_dir.resolve()
        scanned = 0
        compressed = 0
        saved_bytes = 0

        for p in list(root.rglob("*")):
            if is_link_or_junction(p) or not p.is_file() or p.name.endswith(".famtmp") or is_fmc_path(p):
                continue
            scanned += 1
            size = p.stat().st_size
            if not should_try_compress(p.name, size):
                continue
            fmc_path = p.with_name(p.name + FMC_EXT)
            if fmc_path.exists():
                continue
            check_free_disk_space(p.parent, size, min_free_bytes)

            fd, tmp_name = tempfile.mkstemp(dir=p.parent, prefix=".opt_", suffix=".famtmp")
            os.close(fd)
            tmp_path = Path(tmp_name)

            if _is_jpeg_name(p.name):
                raw = p.read_bytes()
                framed, did_compress, info = compress_bytes(raw, p.name)
                if not did_compress:
                    if tmp_path.exists():
                        tmp_path.unlink()
                    continue
                try:
                    tmp_path.write_bytes(framed)
                    tmp_path.replace(fmc_path)
                except Exception:
                    if tmp_path.exists():
                        tmp_path.unlink()
                    raise
            else:
                if not probe_compressible_file(p, size):
                    if tmp_path.exists():
                        tmp_path.unlink()
                    continue
                try:
                    did_compress, info = compress_stream_to_fmc(_iter_file_chunks(p), size, tmp_path, p.name)
                    if not did_compress:
                        if tmp_path.exists():
                            tmp_path.unlink()
                        continue
                    tmp_path.replace(fmc_path)
                except Exception:
                    if tmp_path.exists():
                        tmp_path.unlink()
                    raise

            try:
                retry_win_lock(p.unlink)
            except OSError:
                # Compensating rollback: avoid leaving duplicate file + file.fmc
                if fmc_path.exists():
                    try:
                        fmc_path.unlink()
                    except OSError:
                        pass
                continue

            compressed += 1
            saved_bytes += max(0, info["original_size"] - info["disk_size"])

        return {"scanned": scanned, "compressed": compressed, "saved_bytes": saved_bytes}
    finally:
        _OPTIMIZE_LOCK.release()
