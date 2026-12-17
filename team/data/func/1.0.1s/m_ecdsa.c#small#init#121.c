static int init(EVP_MD_CTX *ctx)
{
    return SHA1_Init(ctx->md_data);
}
