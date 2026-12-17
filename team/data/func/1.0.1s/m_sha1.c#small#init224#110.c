static int init224(EVP_MD_CTX *ctx)
{
    return SHA224_Init(ctx->md_data);
}
