static int final(EVP_MD_CTX *ctx, unsigned char *md)
{
    return MD4_Final(md, ctx->md_data);
}
