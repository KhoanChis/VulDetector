BIGNUM *EC_POINT_point2bn(const EC_GROUP *group, 
                          const EC_POINT *point, 
                          point_conversion_form_t form,
                          BIGNUM *ret,
                          BN_CTX *ctx)
	{
	size_t        buf_len=0;
	unsigned char *buf;

	buf_len = EC_POINT_point2oct(group, point, form,
                                     NULL, 0, ctx);
	if (buf_len == 0)
		return NULL;

	if ((buf = OPENSSL_malloc(buf_len)) == NULL)
		return NULL;

	if (!EC_POINT_point2oct(group, point, form, buf, buf_len, ctx))
		{
		OPENSSL_free(buf);
		return NULL;
		}

	ret = BN_bin2bn(buf, buf_len, ret);

	OPENSSL_free(buf);

	return ret;
}
