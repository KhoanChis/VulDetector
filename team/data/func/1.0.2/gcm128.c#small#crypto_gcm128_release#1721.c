void CRYPTO_gcm128_release(GCM128_CONTEXT *ctx)
{
    if (ctx) {
        OPENSSL_cleanse(ctx, sizeof(*ctx));
        OPENSSL_free(ctx);
    }
}
