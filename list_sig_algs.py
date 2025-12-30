import ctypes
import os

lib = ctypes.CDLL(os.path.expanduser("~/liboqs/build/lib/liboqs.so"))

# Function prototype
lib.OQS_SIG_alg_count.restype = ctypes.c_size_t
lib.OQS_SIG_alg_identifier.argtypes = [ctypes.c_size_t]
lib.OQS_SIG_alg_identifier.restype = ctypes.c_char_p

count = lib.OQS_SIG_alg_count()

print("Enabled Signature Algorithms:")
for i in range(count):
    alg = lib.OQS_SIG_alg_identifier(i).decode()
    print(f" - {alg}")

