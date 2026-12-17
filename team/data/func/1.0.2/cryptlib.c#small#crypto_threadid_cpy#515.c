void CRYPTO_THREADID_cpy(CRYPTO_THREADID *dest, const CRYPTO_THREADID *src)
{
    memcpy(dest, src, sizeof(*src));
}
