void CMAC_CTX_free(CMAC_CTX *ctx)
{
    CMAC_CTX_cleanup(ctx);
    OPENSSL_free(ctx);
}
