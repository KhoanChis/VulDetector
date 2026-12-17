unsigned long EVP_CIPHER_CTX_flags(const EVP_CIPHER_CTX *ctx)
{
#ifdef OPENSSL_FIPS
    return EVP_CIPHER_flags(ctx->cipher);
#else
    return ctx->cipher->flags;
#endif
}
