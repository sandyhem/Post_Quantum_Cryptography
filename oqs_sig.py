import os
import ctypes
import atexit
from ctypes import (
    c_int,
    c_uint8,
    c_size_t,
    POINTER,
    c_char_p,
    c_void_p
)

# ---------------------------
# Load liboqs safely
# ---------------------------

_lib = None


def load_liboqs():
    global _lib
    if _lib is None:
        lib_path = os.path.expanduser("~/liboqs/build/lib/liboqs.so")
        if not os.path.exists(lib_path):
            raise RuntimeError(f"liboqs not found at {lib_path}")

        _lib = ctypes.CDLL(lib_path)

        # Init / cleanup (safe across versions)
        if hasattr(_lib, "OQS_init"):
            try:
                _lib.OQS_init()
                if hasattr(_lib, "OQS_destroy"):
                    atexit.register(_lib.OQS_destroy)
            except Exception:
                pass

        # Free function (MUST be defined)
        _lib.OQS_SIG_free.argtypes = [c_void_p]
        _lib.OQS_SIG_free.restype = None

    return _lib


# ---------------------------
# ML-DSA Signature Wrapper
# ---------------------------

class OQSSignature:
    def __init__(self, algorithm: str):
        """
        algorithm must be one of:
        ML-DSA-44, ML-DSA-65, ML-DSA-87
        """
        self.lib = load_liboqs()

        # Create signature object
        self.lib.OQS_SIG_new.argtypes = [c_char_p]
        self.lib.OQS_SIG_new.restype = c_void_p

        self.sig = self.lib.OQS_SIG_new(algorithm.encode())
        if not self.sig:
            raise RuntimeError(f"Failed to initialize algorithm {algorithm}")

        # Function prototypes
        self.lib.OQS_SIG_keypair.argtypes = [
            c_void_p,
            POINTER(c_uint8),
            POINTER(c_uint8)
        ]
        self.lib.OQS_SIG_keypair.restype = c_int

        self.lib.OQS_SIG_sign.argtypes = [
            c_void_p,
            POINTER(c_uint8),
            POINTER(c_size_t),
            POINTER(c_uint8),
            c_size_t,
            POINTER(c_uint8)
        ]
        self.lib.OQS_SIG_sign.restype = c_int

        self.lib.OQS_SIG_verify.argtypes = [
            c_void_p,
            POINTER(c_uint8),
            c_size_t,
            POINTER(c_uint8),
            c_size_t,
            POINTER(c_uint8)
        ]
        self.lib.OQS_SIG_verify.restype = c_int

        # Read algorithm parameters from struct
        class SIG_STRUCT(ctypes.Structure):
            _fields_ = [
                ("method_name", c_char_p),
                ("alg_version", c_char_p),
                ("claimed_nist_level", c_uint8),
                ("euf_cma", c_uint8),
                ("length_public_key", c_size_t),
                ("length_secret_key", c_size_t),
                ("length_signature", c_size_t),
            ]

        params = ctypes.cast(self.sig, POINTER(SIG_STRUCT)).contents
        self.pk_len = params.length_public_key
        self.sk_len = params.length_secret_key
        self.sig_len = params.length_signature

    # ---------------------------
    # Key generation
    # ---------------------------

    def keypair(self):
        pk = (c_uint8 * self.pk_len)()
        sk = (c_uint8 * self.sk_len)()

        ret = self.lib.OQS_SIG_keypair(self.sig, pk, sk)
        if ret != 0:
            raise RuntimeError("ML-DSA keypair generation failed")

        return bytes(pk), bytes(sk)

    # ---------------------------
    # Sign
    # ---------------------------

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        if isinstance(message, str):
            message = message.encode()

        signature = (c_uint8 * self.sig_len)()
        sig_len = c_size_t(self.sig_len)

        msg_buf = (c_uint8 * len(message))(*message)
        sk_buf = (c_uint8 * len(secret_key))(*secret_key)

        ret = self.lib.OQS_SIG_sign(
            self.sig,
            signature,
            ctypes.byref(sig_len),
            msg_buf,
            len(message),
            sk_buf
        )

        if ret != 0:
            raise RuntimeError("ML-DSA signing failed")

        return bytes(signature[:sig_len.value])

    # ---------------------------
    # Verify
    # ---------------------------

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        if isinstance(message, str):
            message = message.encode()

        msg_buf = (c_uint8 * len(message))(*message)
        sig_buf = (c_uint8 * len(signature))(*signature)
        pk_buf = (c_uint8 * len(public_key))(*public_key)

        ret = self.lib.OQS_SIG_verify(
            self.sig,
            msg_buf,
            len(message),
            sig_buf,
            len(signature),
            pk_buf
        )

        return ret == 0

    # ---------------------------
    # Cleanup
    # ---------------------------

    def __del__(self):
        if hasattr(self, "sig") and self.sig:
            self.lib.OQS_SIG_free(self.sig)
            self.sig = None

