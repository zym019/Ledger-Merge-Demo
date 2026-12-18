
import importlib.util as _ilu
import os as _os

_p = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "chain.py")
_spec = _ilu.spec_from_file_location("_pocdemo_chain_impl", _p)
_mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

derive_user_master = _mod.derive_user_master
derive_user_priv = _mod.derive_user_priv
derive_user_pub = _mod.derive_user_pub
Chain = _mod.Chain

__all__ = ["derive_user_master", "derive_user_priv", "derive_user_pub", "Chain"]
