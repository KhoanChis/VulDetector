static int init(EVP_MD_CTX *ctx)
{
    return SHA_Init(ctx->md_data);
}
