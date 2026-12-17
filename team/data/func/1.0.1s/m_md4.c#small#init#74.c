static int init(EVP_MD_CTX *ctx)
{
    return MD4_Init(ctx->md_data);
}
