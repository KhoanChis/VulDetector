static int init512(EVP_MD_CTX *ctx)
{
    return SHA512_Init(ctx->md_data);
}
