"""Structured rotating file logging for FamDrive."""
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import threading

_LOG_LOCK = threading.Lock()
_CURRENT_LOG_PATH: Path | None = None


def configure_logging(data_dir: Path) -> logging.Logger:
    """Configure an idempotent rotating logger writing to `data/famdrive.log`."""
    global _CURRENT_LOG_PATH
    logger = logging.getLogger("famdrive")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_path = (Path(data_dir) / "famdrive.log").resolve()
    with _LOG_LOCK:
        if _CURRENT_LOG_PATH == log_path and logger.handlers:
            return logger

        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            try:
                handler.close()
            except OSError:
                pass

        Path(data_dir).mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            log_path,
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        logger.addHandler(handler)
        _CURRENT_LOG_PATH = log_path
    return logger


def close_logging(data_dir: Path | None = None) -> None:
    """Close open file handlers for `famdrive` so temp directories can be cleaned on Windows."""
    global _CURRENT_LOG_PATH
    logger = logging.getLogger("famdrive")
    target = (Path(data_dir) / "famdrive.log").resolve() if data_dir is not None else None
    with _LOG_LOCK:
        if target is not None and _CURRENT_LOG_PATH is not None and _CURRENT_LOG_PATH != target:
            return
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            try:
                handler.close()
            except OSError:
                pass
        _CURRENT_LOG_PATH = None
