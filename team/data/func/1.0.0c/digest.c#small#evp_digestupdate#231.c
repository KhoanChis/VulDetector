int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t count)
	{
	return ctx->update(ctx,data,count);
	}
