static int init(EVP_MD_CTX *ctx)
{
    return MDC2_Init(ctx->md_data);
}
