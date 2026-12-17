static int update(EVP_MD_CTX *ctx, const void *data, size_t count)
{
    return SHA_Update(ctx->md_data, data, count);
}
