int HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len)
	{
	return EVP_DigestUpdate(&ctx->md_ctx,data,len);
	}
