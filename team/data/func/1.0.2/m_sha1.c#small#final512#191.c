static int final512(EVP_MD_CTX *ctx, unsigned char *md)
{
    return SHA512_Final(md, ctx->md_data);
}
