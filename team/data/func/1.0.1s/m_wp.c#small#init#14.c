static int init(EVP_MD_CTX *ctx)
{
    return WHIRLPOOL_Init(ctx->md_data);
}
