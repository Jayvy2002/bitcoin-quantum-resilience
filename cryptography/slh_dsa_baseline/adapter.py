"""Pure SLH-DSA interface for synthetic experiments."""

import ctypes as C


SIGNATURE_SIZES = {"SLH-DSA-SHA2-128s": 7856, "SLH-DSA-SHA2-128f": 17088}
PUBLIC_KEY_SIZE = 32
PRIVATE_KEY_SIZE = 64
SEED_SIZE = 16


def verify(backend, parameter_set, public_key, message, signature, context=b""):
    if type(public_key) is not bytes or len(public_key) != PUBLIC_KEY_SIZE:
        return False
    if type(message) is not bytes:
        return False
    if type(signature) is not bytes or len(signature) != SIGNATURE_SIZES[parameter_set]:
        return False
    if type(context) is not bytes or len(context) > 255:
        return False
    return backend.verify(parameter_set, public_key, message, signature, context)


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class Reference:
    """Bindings to the pinned slhdsa-c implementation."""

    def __init__(self, path):
        library = C.CDLL(str(path.resolve()))
        ptr, size, data = C.c_void_p, C.c_size_t, C.c_char_p
        self._params = {name: C.c_char.in_dll(library, name.lower().replace("-", "_"))
                        for name in SIGNATURE_SIZES}
        self._keygen = bind(library, "slh_keygen_internal", C.c_int,
                            ptr, ptr, data, data, data, ptr)
        self._sign = bind(library, "slh_sign", size, ptr, data, size, data, size, data, data, ptr)
        self._verify = bind(library, "slh_verify", C.c_int,
                            data, size, data, size, data, size, ptr, ptr)

    def keygen(self, parameter_set, sk_seed, sk_prf, pk_seed):
        if any(len(seed) != SEED_SIZE for seed in (sk_seed, sk_prf, pk_seed)):
            raise ValueError("expected three 16-byte seeds")
        sk, pk = C.create_string_buffer(PRIVATE_KEY_SIZE), C.create_string_buffer(PUBLIC_KEY_SIZE)
        result = self._keygen(sk, pk, sk_seed, sk_prf, pk_seed, C.byref(self._params[parameter_set]))
        if result != 0:
            raise RuntimeError(f"slhdsa-c key generation returned {result}")
        return pk.raw, sk.raw

    def sign(self, parameter_set, private_key, message, context, randomness):
        if len(private_key) != PRIVATE_KEY_SIZE or len(context) > 255:
            raise ValueError("invalid private key or context length")
        if randomness is not None and len(randomness) != SEED_SIZE:
            raise ValueError("invalid additional randomness length")
        signature = C.create_string_buffer(SIGNATURE_SIZES[parameter_set])
        size = self._sign(signature, message, len(message), context, len(context), private_key,
                          randomness, C.byref(self._params[parameter_set]))
        if size != len(signature):
            raise RuntimeError(f"slhdsa-c returned unexpected signature length {size}")
        return signature.raw

    def verify(self, parameter_set, public_key, message, signature, context):
        key = (C.c_char * PUBLIC_KEY_SIZE).from_buffer_copy(public_key)
        return self._verify(message, len(message), signature, len(signature), context, len(context),
                            key, C.byref(self._params[parameter_set])) == 1
