static int final(EVP_MD_CTX *ctx, unsigned char *md)
{
    return MDC2_Final(md, ctx->md_data);
}
