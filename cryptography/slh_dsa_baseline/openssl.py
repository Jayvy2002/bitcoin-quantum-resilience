"""OpenSSL EVP bindings for the R04 differential run on Linux."""

from contextlib import contextmanager
import ctypes as C
import os

from .adapter import bind, PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZES


class Param(C.Structure):
    # Public OSSL_PARAM ABI from OpenSSL include/openssl/core.h.
    _fields_ = [("key", C.c_char_p), ("data_type", C.c_uint), ("data", C.c_void_p),
                ("data_size", C.c_size_t), ("return_size", C.c_size_t)]


def require(result, operation):
    if result != 1:
        raise RuntimeError(f"OpenSSL {operation} returned {result}")


class OpenSSL:
    def __init__(self, path):
        # CPython's hashlib may already have loaded the system libcrypto.
        lib = C.CDLL(str(path.resolve()), mode=os.RTLD_LOCAL | os.RTLD_DEEPBIND)
        ptr, size, data, result_size = C.c_void_p, C.c_size_t, C.c_char_p, C.POINTER(C.c_size_t)
        self._ctx_new = bind(lib, "EVP_PKEY_CTX_new_from_name", ptr, ptr, data, data)
        self._ctx_free = bind(lib, "EVP_PKEY_CTX_free", None, ptr)
        self._keygen_init = bind(lib, "EVP_PKEY_keygen_init", C.c_int, ptr)
        self._set_params = bind(lib, "EVP_PKEY_CTX_set_params", C.c_int, ptr, ptr)
        self._generate = bind(lib, "EVP_PKEY_generate", C.c_int, ptr, C.POINTER(ptr))
        self._get_public = bind(lib, "EVP_PKEY_get_raw_public_key", C.c_int, ptr, ptr, result_size)
        self._get_private = bind(lib, "EVP_PKEY_get_raw_private_key", C.c_int, ptr, ptr, result_size)
        self._new_public = bind(lib, "EVP_PKEY_new_raw_public_key_ex", ptr, ptr, data, data, data, size)
        self._new_private = bind(lib, "EVP_PKEY_new_raw_private_key_ex", ptr, ptr, data, data, data, size)
        self._free_key = bind(lib, "EVP_PKEY_free", None, ptr)
        self._md_new = bind(lib, "EVP_MD_CTX_new", ptr)
        self._md_free = bind(lib, "EVP_MD_CTX_free", None, ptr)
        self._sign_init = bind(lib, "EVP_DigestSignInit_ex", C.c_int, ptr, ptr, data, ptr, data, ptr, ptr)
        self._verify_init = bind(lib, "EVP_DigestVerifyInit_ex", C.c_int, ptr, ptr, data, ptr, data, ptr, ptr)
        self._sign = bind(lib, "EVP_DigestSign", C.c_int, ptr, ptr, result_size, data, size)
        self._verify = bind(lib, "EVP_DigestVerify", C.c_int, ptr, data, size, data, size)
        self._octets = bind(lib, "OSSL_PARAM_construct_octet_string", Param, data, data, size)
        self._int = bind(lib, "OSSL_PARAM_construct_int", Param, data, C.POINTER(C.c_int))
        self._end = bind(lib, "OSSL_PARAM_construct_end", Param)
        self.version = bind(lib, "OpenSSL_version", data, C.c_int)(0).decode("ascii")
        self._provider = b"provider=default"

    def _params(self, *params):
        return (Param * (len(params) + 1))(*params, self._end())

    def keygen(self, parameter_set, sk_seed, sk_prf, pk_seed):
        context = self._ctx_new(None, parameter_set.encode("ascii"), self._provider)
        if not context:
            raise RuntimeError("OpenSSL key generation context allocation failed")
        key = C.c_void_p()
        seed = sk_seed + sk_prf + pk_seed
        try:
            require(self._keygen_init(context), "keygen init")
            params = self._params(self._octets(b"seed", seed, len(seed)))
            require(self._set_params(context, params), "set seeds")
            require(self._generate(context, C.byref(key)), "key generation")
            pk = C.create_string_buffer(PUBLIC_KEY_SIZE)
            sk = C.create_string_buffer(PRIVATE_KEY_SIZE)
            pk_size, sk_size = C.c_size_t(len(pk)), C.c_size_t(len(sk))
            require(self._get_public(key, pk, C.byref(pk_size)), "export public key")
            require(self._get_private(key, sk, C.byref(sk_size)), "export private key")
            return pk.raw[:pk_size.value], sk.raw[:sk_size.value]
        finally:
            self._free_key(key)
            self._ctx_free(context)

    @contextmanager
    def _message_context(self, import_key, parameter_set, raw_key):
        key = import_key(None, parameter_set.encode("ascii"), self._provider, raw_key, len(raw_key))
        ctx = self._md_new()
        try:
            if not key or not ctx:
                raise RuntimeError("OpenSSL raw key import or message context allocation failed")
            yield ctx, key
        finally:
            self._md_free(ctx)
            self._free_key(key)

    def sign(self, parameter_set, private_key, message, context, randomness):
        deterministic = C.c_int(1)
        if randomness is None:
            random_parameter = self._int(b"deterministic", C.byref(deterministic))
        else:
            random_parameter = self._octets(b"test-entropy", randomness, len(randomness))
        params = self._params(self._octets(b"context-string", context, len(context)), random_parameter)
        signature = C.create_string_buffer(SIGNATURE_SIZES[parameter_set])
        size = C.c_size_t(len(signature))
        with self._message_context(self._new_private, parameter_set, private_key) as (ctx, key):
            require(self._sign_init(ctx, None, None, None, self._provider, key, params), "sign init")
            require(self._sign(ctx, signature, C.byref(size), message, len(message)), "sign")
        return signature.raw[:size.value]

    def verify(self, parameter_set, public_key, message, signature, context):
        params = self._params(self._octets(b"context-string", context, len(context)))
        with self._message_context(self._new_public, parameter_set, public_key) as (ctx, key):
            require(self._verify_init(ctx, None, None, None, self._provider, key, params), "verify init")
            result = self._verify(ctx, signature, len(signature), message, len(message))
        if result < 0:
            raise RuntimeError(f"OpenSSL verify returned {result}")
        return result == 1
