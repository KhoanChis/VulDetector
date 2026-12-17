static int init(EVP_MD_CTX *ctx)
{
    return RIPEMD160_Init(ctx->md_data);
}
