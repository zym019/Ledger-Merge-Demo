
import hashlib
import json
import os
import tempfile
import threading

_EXE = None
_DATA_DIR = None


def set_data_dir(d):
    global _DATA_DIR
    _DATA_DIR = os.path.abspath(d)


def data_dir():
    if not _DATA_DIR:
        raise RuntimeError("proof_store needs set_data_dir first (y's data dir)")
    return _DATA_DIR


def _s_provisional(chain_id: str, height: int) -> str:
    return f"s{chain_id}_{height}"


def _s_final(y_height: int, j: int) -> str:
    return f"s{y_height}_{j}"


def s_path(y_height: int, j: int) -> str:
    return os.path.join(data_dir(), f"s{y_height}_{j}.json")


def digest(proof: dict) -> str:
    blob = json.dumps(proof, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def store_path(hash_name: str) -> str:
    return os.path.join(data_dir(), f"{hash_name}.json")


def _write_file(hash_name: str, record: dict) -> dict:
    p = store_path(hash_name)
    d = os.path.dirname(p)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return {"ok": True, "store": p, "via": "file"}


def _read_file(hash_name: str):
    try:
        with open(store_path(hash_name), "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _put_raw(hash_name: str, record: dict, timeout=120) -> dict:
    return _write_file(hash_name, record)


_GET_CONC = max(1, int(os.environ.get("POC_PROOF_GET_CONCURRENCY", "4")))
_get_sem = threading.BoundedSemaphore(_GET_CONC)


def _get_raw(hash_name: str, timeout=120):
    return _read_file(hash_name)


def put_provisional(chain_id: str, height: int, record: dict, timeout=120) -> dict:
    return _put_raw(_s_provisional(chain_id, height), record, timeout)


def get_provisional(chain_id: str, height: int, timeout=120):
    return _get_raw(_s_provisional(chain_id, height), timeout)


def finalize_name(chain_id: str, height: int, y_height: int, j: int) -> None:
    src = os.path.join(data_dir(), f"s{chain_id}_{height}.json")
    dst = os.path.join(data_dir(), f"s{y_height}_{j}.json")
    if os.path.exists(src):
        os.replace(src, dst)


def put(y_height: int, j: int, record: dict, timeout=120) -> dict:
    return _put_raw(_s_final(y_height, j), record, timeout)


def get(y_height: int, j: int, timeout=120):
    return _get_raw(_s_final(y_height, j), timeout)
