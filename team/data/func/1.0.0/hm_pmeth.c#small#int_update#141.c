static int int_update(EVP_MD_CTX *ctx,const void *data,size_t count)
	{
	HMAC_PKEY_CTX *hctx = ctx->pctx->data;
	HMAC_Update(&hctx->ctx, data, count);
	return 1;
	}
