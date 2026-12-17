static int final(EVP_MD_CTX *ctx, unsigned char *md)
{
    return RIPEMD160_Final(md, ctx->md_data);
}
