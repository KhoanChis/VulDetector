void TS_VERIFY_CTX_init(TS_VERIFY_CTX *ctx)
	{
	assert(ctx != NULL);
	memset(ctx, 0, sizeof(TS_VERIFY_CTX));
	}
