"""Transparent, SHA-256-verified lossless compression engine (.fmc / FMC1)."""
import hashlib
from pathlib import Path
import struct
import zlib

try:
    import zstandard as zstd
except ImportError:
    zstd = None

FMC_EXT = ".fmc"
FMC_MAGIC = b"FMC1"
ALGO_ZLIB = 1
ALGO_ZSTD = 2
HEADER_STRUCT = struct.Struct(">4sBQ32s")

MIN_COMPRESS_SIZE = 1024
MIN_SAVINGS_RATIO = 0.95

SKIP_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic",
    ".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v",
    ".mp3", ".aac", ".ogg", ".opus", ".flac", ".m4a",
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".br", ".woff2",
    FMC_EXT,
}


def default_engine_name() -> str:
    return "zstd" if zstd is not None else "zlib"


def is_fmc_path(path: Path) -> bool:
    return path.name.lower().endswith(FMC_EXT)


def logical_name(path: Path) -> str:
    name = path.name
    return name[:-len(FMC_EXT)] if is_fmc_path(path) else name


def should_try_compress(filename: str, size: int) -> bool:
    if size < MIN_COMPRESS_SIZE:
        return False
    ext = Path(filename).suffix.lower()
    return ext not in SKIP_EXTS


def read_fmc_header(path: Path) -> dict:
    """Read the 45-byte FMC1 header without decompressing the file payload."""
    disk_size = path.stat().st_size
    with path.open("rb") as f:
        hdr = f.read(HEADER_STRUCT.size)
    if len(hdr) < HEADER_STRUCT.size:
        raise ValueError("Truncated .fmc header")
    magic, algo_id, orig_size, sha_bytes = HEADER_STRUCT.unpack(hdr)
    if magic != FMC_MAGIC:
        raise ValueError("Invalid .fmc magic header")
    algo_name = "zstd" if algo_id == ALGO_ZSTD else "zlib" if algo_id == ALGO_ZLIB else "unknown"
    saved_bytes = max(0, orig_size - disk_size)
    saved_pct = round((saved_bytes / orig_size) * 100.0, 1) if orig_size > 0 else 0.0
    return {
        "algo": algo_name,
        "original_size": orig_size,
        "disk_size": disk_size,
        "saved_bytes": saved_bytes,
        "saved_pct": saved_pct,
        "sha256_hex": sha_bytes.hex(),
    }


def compress_bytes(raw: bytes, filename: str, force: bool = False) -> tuple[bytes, bool, dict]:
    """Compress `raw` if beneficial; returns (output_bytes, did_compress, info)."""
    orig_size = len(raw)
    if not force and not should_try_compress(filename, orig_size):
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    sha_bytes = hashlib.sha256(raw).digest()
    if zstd is not None:
        algo_id = ALGO_ZSTD
        algo_name = "zstd"
        payload = zstd.ZstdCompressor(level=3).compress(raw)
    else:
        algo_id = ALGO_ZLIB
        algo_name = "zlib"
        payload = zlib.compress(raw, level=6)

    framed = HEADER_STRUCT.pack(FMC_MAGIC, algo_id, orig_size, sha_bytes) + payload
    if orig_size == 0 or len(framed) >= orig_size * MIN_SAVINGS_RATIO:
        return raw, False, {"algo": None, "original_size": orig_size, "disk_size": orig_size}

    return framed, True, {
        "algo": algo_name,
        "original_size": orig_size,
        "disk_size": len(framed),
    }


def decompress_bytes(framed: bytes) -> bytes:
    """Decompress FMC1 payload and verify original byte length + SHA-256."""
    if len(framed) < HEADER_STRUCT.size:
        raise ValueError("Corrupt .fmc file: header too short")
    magic, algo_id, orig_size, expected_sha = HEADER_STRUCT.unpack(framed[:HEADER_STRUCT.size])
    if magic != FMC_MAGIC:
        raise ValueError("Invalid .fmc magic header")
    payload = framed[HEADER_STRUCT.size:]

    if algo_id == ALGO_ZSTD:
        if zstd is None:
            raise ValueError("zstandard package is required to read this .fmc file")
        try:
            plain = zstd.ZstdDecompressor().decompress(payload)
        except Exception as exc:
            raise ValueError(f"Corrupt zstd payload: {exc}") from exc
    elif algo_id == ALGO_ZLIB:
        try:
            plain = zlib.decompress(payload)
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
    return decompress_bytes(path.read_bytes())


def _unique_logical_base(directory: Path, filename: str) -> Path:
    clean = Path(filename.replace("\\", "/")).name.strip()
    if not clean or clean in (".", "..") or "/" in clean or "\\" in clean or ":" in clean or "\x00" in clean:
        raise ValueError("Invalid file name")
    if clean.lower().endswith(FMC_EXT):
        clean = clean[:-len(FMC_EXT)] or "file"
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
    base_path = _unique_logical_base(directory, filename)
    if enabled:
        out_bytes, did_compress, _ = compress_bytes(raw, base_path.name)
    else:
        out_bytes, did_compress = raw, False

    final_path = base_path.with_name(base_path.name + FMC_EXT) if did_compress else base_path
    tmp_path = final_path.with_name(final_path.name + ".famtmp")
    tmp_path.write_bytes(out_bytes)
    tmp_path.replace(final_path)
    return final_path


def compress_existing_files(storage_dir: Path) -> dict:
    """Retroactively compress existing uncompressed compressible files in `storage_dir`."""
    root = storage_dir.resolve()
    scanned = 0
    compressed = 0
    saved_bytes = 0

    for p in list(root.rglob("*")):
        if not p.is_file() or p.name.endswith(".famtmp") or is_fmc_path(p):
            continue
        scanned += 1
        size = p.stat().st_size
        if not should_try_compress(p.name, size):
            continue
        raw = p.read_bytes()
        framed, did_compress, info = compress_bytes(raw, p.name)
        if not did_compress:
            continue
        fmc_path = p.with_name(p.name + FMC_EXT)
        if fmc_path.exists():
            continue
        tmp_path = fmc_path.with_name(fmc_path.name + ".famtmp")
        tmp_path.write_bytes(framed)
        tmp_path.replace(fmc_path)
        p.unlink()
        compressed += 1
        saved_bytes += max(0, info["original_size"] - info["disk_size"])

    return {"scanned": scanned, "compressed": compressed, "saved_bytes": saved_bytes}
