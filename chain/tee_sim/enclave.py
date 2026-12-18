
import bls_multisig
from enclave_core import SgxEnclave


class SimEnclave(SgxEnclave):

    backend = "sim"

    def probe_signature(self, msg: bytes) -> bytes:
        return bls_multisig.sign(int(self._unseal()).to_bytes(32, "big"), msg)

    def describe(self) -> dict:
        return {"backend": self.backend, "member": self.member,
                "identifier": self.identifier,
                "measurement": self.measurement.hex(),
                "isolated": False}


def make(member: str, key_hex: str, t: int, members: list, **kw) -> SimEnclave:
    return SimEnclave(member, key_hex, int(t), [str(m) for m in members], **kw)
