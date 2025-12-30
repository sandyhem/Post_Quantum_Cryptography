from oqs_sig import OQSSignature

sig = OQSSignature("ML-DSA-65")

public_key, secret_key = sig.keypair()

message = b"post-quantum secure system"

signature = sig.sign(message, secret_key)
valid = sig.verify(message, signature, public_key)

print("ML-DSA signature valid:", valid)


