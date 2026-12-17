static int init384(EVP_MD_CTX *ctx)
{
    return SHA384_Init(ctx->md_data);
}
