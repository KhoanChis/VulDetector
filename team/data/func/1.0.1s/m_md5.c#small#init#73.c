static int init(EVP_MD_CTX *ctx)
{
    return MD5_Init(ctx->md_data);
}
