static int null_init_key(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                         const unsigned char *iv, int enc)
{
    /*      memset(&(ctx->c),0,sizeof(ctx->c)); */
    return 1;
}
