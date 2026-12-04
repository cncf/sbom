from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def digest(data):
    value = hashes.Hash(hashes.SHA256())
    value.update(data)
    return value.finalize()


def cipher(key, nonce):
    return Cipher(algorithms.AES(key), modes.GCM(nonce))
