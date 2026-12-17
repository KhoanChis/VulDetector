static int int_update(EVP_MD_CTX *ctx, const void *data, size_t count)
{
    if (!CMAC_Update(ctx->pctx->data, data, count))
        return 0;
    return 1;
}
