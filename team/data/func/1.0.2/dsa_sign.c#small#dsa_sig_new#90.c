DSA_SIG *DSA_SIG_new(void)
{
    DSA_SIG *sig;
    sig = OPENSSL_malloc(sizeof(DSA_SIG));
    if (!sig)
        return NULL;
    sig->r = NULL;
    sig->s = NULL;
    return sig;
}
