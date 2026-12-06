"""Pure SLH-DSA interface for synthetic experiments."""


def verify(backend, parameter_set, public_key, message, signature, context=b""):
    return False
