void ECDSA_METHOD_free(ECDSA_METHOD *ecdsa_method)
{
    if (ecdsa_method->flags & ECDSA_METHOD_FLAG_ALLOCATED)
        OPENSSL_free(ecdsa_method);
}
