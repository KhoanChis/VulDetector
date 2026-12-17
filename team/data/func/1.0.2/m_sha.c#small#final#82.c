static int final(EVP_MD_CTX *ctx, unsigned char *md)
{
    return SHA_Final(md, ctx->md_data);
}
