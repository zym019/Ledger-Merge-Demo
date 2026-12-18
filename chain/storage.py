
import json
import os
import tempfile

from config import SCHEMA_VERSION

HEADER_DIR = "header"
DATA_DIR = "data"
REF_DIR = "ref"
TMP_DIR = "tmp"


def check_schema(obj: dict, what: str) -> None:
    if not isinstance(obj, dict) or not obj:
        return
    v = obj.get("schema_version")
    if v == SCHEMA_VERSION:
        return
    raise ValueError(
        f"data format version mismatch: {what} is v{v} (or has no version), the current code is v{SCHEMA_VERSION}. "
        f"the old field layout (with merge_seq/tag/n_included/included_root) is incompatible with the final one; "
        f"the POC has no migrator; wipe that node's data dir and rerun.")


class Storage:

    def __init__(self, root: str, data_prefix: str = "tx", with_ref: bool = False):
        self.root = os.path.abspath(root)
        self.header_dir = os.path.join(self.root, HEADER_DIR)
        self.data_dir = os.path.join(self.root, DATA_DIR)
        self.ref_dir = os.path.join(self.root, REF_DIR)
        self.tmp_dir = os.path.join(self.root, TMP_DIR)
        self.data_prefix = data_prefix
        self.with_ref = with_ref
        os.makedirs(self.header_dir, exist_ok=True)
        os.makedirs(self.data_dir, exist_ok=True)
        if with_ref:
            os.makedirs(self.ref_dir, exist_ok=True)

    @staticmethod
    def _write(path: str, obj):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            try:
                _dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
                try:
                    os.fsync(_dfd)
                finally:
                    os.close(_dfd)
            except OSError:
                pass
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    @staticmethod
    def _read(path: str):
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def header_path(self, height: int) -> str:
        return os.path.join(self.header_dir, f"h{height}.json")

    def save_header(self, header: dict, extra: dict = None):
        obj = dict(header)
        if extra:
            obj.update(extra)
        obj["schema_version"] = SCHEMA_VERSION
        self._write(self.header_path(header["height"]), obj)

    def load_header(self, height: int):
        return self._read(self.header_path(height))

    def list_heights(self) -> list:
        out = []
        if not os.path.isdir(self.header_dir):
            return []
        for fn in os.listdir(self.header_dir):
            if fn.startswith("h") and fn.endswith(".json"):
                try:
                    out.append(int(fn[1:-5]))
                except ValueError:
                    pass
        return sorted(out)

    def tx_path(self, height: int, idx: int) -> str:
        return os.path.join(self.data_dir, f"{self.data_prefix}{height}_{idx}.json")

    def _parse_tx_name(self, fn: str):
        stem = fn[len(self.data_prefix):-len(".json")]
        h, i = stem.split("_")
        return int(h), int(i)

    def save_tx(self, height: int, idx: int, tx_json: dict):
        self._write(self.tx_path(height, idx), tx_json)

    def load_tx(self, height: int, idx: int):
        return self._read(self.tx_path(height, idx))

    def save_entry(self, height: int, idx: int, entry: dict):
        self._write(self.tx_path(height, idx), entry)

    def load_entry(self, height: int, idx: int):
        return self._read(self.tx_path(height, idx))

    def tmp_entry_path(self, chain_id: str, height: int) -> str:
        return os.path.join(self.tmp_dir, f"b{chain_id}_{height}.json")

    def save_tmp_entry(self, chain_id: str, height: int, entry: dict):
        os.makedirs(self.tmp_dir, exist_ok=True)
        self._write(self.tmp_entry_path(chain_id, height), entry)

    def load_tmp_entry(self, chain_id: str, height: int):
        return self._read(self.tmp_entry_path(chain_id, height))

    def list_tmp_entries(self) -> list:
        if not os.path.isdir(self.tmp_dir):
            return []
        out = []
        for fn in os.listdir(self.tmp_dir):
            if not (fn.startswith("b") and fn.endswith(".json")):
                continue
            mid = fn[1:-5]
            if "_" not in mid:
                continue
            chain_id, _, hs = mid.rpartition("_")
            try:
                height = int(hs)
            except ValueError:
                continue
            e = self.load_tmp_entry(chain_id, height)
            if e:
                out.append((chain_id, height, e))
        return sorted(out, key=lambda x: (x[0], x[1]))

    def drop_tmp_entry(self, chain_id: str, height: int):
        try:
            os.remove(self.tmp_entry_path(chain_id, height))
        except FileNotFoundError:
            pass

    def named_path(self, name: str) -> str:
        return os.path.join(self.data_dir, name)

    def save_named(self, name: str, obj):
        self._write(self.named_path(name), obj)

    def load_named(self, name: str):
        return self._read(self.named_path(name))

    def ref_path(self, name: str) -> str:
        p = os.path.realpath(os.path.join(self.ref_dir, name))
        if os.path.dirname(p) != os.path.realpath(self.ref_dir):
            raise ValueError(f"invalid ref file name: {name!r} (path separators and parent dirs are not allowed)")
        return p

    def save_ref(self, name: str, obj):
        os.makedirs(self.ref_dir, exist_ok=True)
        self._write(self.ref_path(name), obj)

    def load_ref(self, name: str):
        return self._read(self.ref_path(name))

    def list_ref(self) -> list:
        if not os.path.isdir(self.ref_dir):
            return []
        return sorted(f for f in os.listdir(self.ref_dir) if f.endswith(".json"))

    def delete_ref(self, name: str):
        p = self.ref_path(name)
        if os.path.dirname(os.path.realpath(p)) == os.path.realpath(self.ref_dir):
            os.remove(p)

    def list_tx_files(self, height: int) -> list:
        prefix = f"{self.data_prefix}{height}_"
        if not os.path.isdir(self.data_dir):
            return []
        items = []
        for fn in os.listdir(self.data_dir):
            if not (fn.startswith(prefix) and fn.endswith(".json")):
                continue
            try:
                idx = int(fn[len(prefix):-5])
            except ValueError:
                continue
            items.append((idx, fn))
        items.sort()
        out = []
        for expect, (_idx, fn) in enumerate(items):
            if _idx != expect:
                raise ValueError(
                    f"h{height} data files are not numbered contiguously: expected {expect}, got {_idx} "
                    f"({fn}) => incomplete data on disk (a crash mid-persist?)")
            o = self._read(os.path.join(self.data_dir, fn))
            if o is None:
                raise ValueError(
                    f"cannot read the h{height} data file: {fn} => incomplete data on disk")
            out.append(o)
        return out

    def list_entries(self, height: int) -> list:
        return self.list_tx_files(height)

    def load_block_txs(self, height: int) -> list:
        return self.list_tx_files(height)

    def clear_block_txs(self, height: int) -> int:
        if not os.path.isdir(self.data_dir):
            return 0
        prefix = f"{self.data_prefix}{height}_"
        n = 0
        for fn in list(os.listdir(self.data_dir)):
            if not (fn.startswith(prefix) and fn.endswith(".json")):
                continue
            try:
                os.remove(os.path.join(self.data_dir, fn))
                n += 1
            except OSError:
                pass
        return n

    def cleanup_orphan_data(self, valid_heights) -> int:
        if not os.path.isdir(self.data_dir):
            return 0
        valid = set(valid_heights or [])
        removed = 0
        for fn in list(os.listdir(self.data_dir)):
            if not (fn.startswith(self.data_prefix) and fn.endswith(".json")):
                continue
            mid = fn[len(self.data_prefix):-5]
            if "_" not in mid:
                continue
            hs, _, _js = mid.partition("_")
            try:
                height = int(hs)
            except ValueError:
                continue
            if height in valid:
                continue
            try:
                os.remove(os.path.join(self.data_dir, fn))
                removed += 1
            except OSError:
                pass
        return removed

    def scan(self):
        headers = {}
        for fn in sorted(os.listdir(self.header_dir)):
            if not (fn.startswith("h") and fn.endswith(".json")):
                continue
            o = self._read(os.path.join(self.header_dir, fn))
            if o:
                headers[o["height"]] = o

        txs_by_height, txid_index = {}, {}
        names = [fn for fn in os.listdir(self.data_dir)
                 if fn.startswith(self.data_prefix) and fn.endswith(".json")]
        names.sort(key=self._parse_tx_name)
        for fn in names:
            o = self._read(os.path.join(self.data_dir, fn))
            if not o:
                continue
            h, i = self._parse_tx_name(fn)
            txs_by_height.setdefault(h, []).append(o)
            txid_index[o["txid"]] = (h, i)
        return headers, txs_by_height, txid_index

    def stats(self) -> dict:
        return {
            "root": self.root,
            "headers": len(self.list_heights()),
            "txs": (len([f for f in os.listdir(self.data_dir) if f.endswith(".json")])
                    if os.path.isdir(self.data_dir) else 0),
            "ref": (len([f for f in os.listdir(self.ref_dir) if f.endswith(".json")])
                    if os.path.isdir(self.ref_dir) else 0),
        }

    @property
    def state_path(self) -> str:
        return os.path.join(self.root, "state.json")

    def save_state(self, obj: dict):
        self._write(self.state_path, dict(obj, schema_version=SCHEMA_VERSION))

    def load_state(self):
        return self._read(self.state_path)
