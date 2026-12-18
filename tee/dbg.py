import hashlib, json, os, sys
_DEMO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(_DEMO, "chain"))
import enclave_core as EC
p = EC.__file__
print("enclave_core from:", p)
print("file sha256:", hashlib.sha256(open(p, "rb").read()).hexdigest()[:16])
print("has pk_hex:", hasattr(EC, "pk_hex"))
cfg = json.load(open(os.path.join(_DEMO, "config.t1.json")))
th = cfg["params"]["threshold"]
m = [str(x) for x in th["members"]]
yp = (cfg.get("y") or {}).get("pubkey")
print("y_pubkey in cfg:", str(yp)[:20])
print("meas(with y):", EC.mrenclave(EC.enclave_config("t1", int(th["t"]), m, yp)).hex()[:24])
