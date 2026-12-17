static int init256(EVP_MD_CTX *ctx)
{
    return SHA256_Init(ctx->md_data);
}
