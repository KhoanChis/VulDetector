EC_POINT *EC_POINT_hex2point(const EC_GROUP *group,
                             const char *buf,
                             EC_POINT *point,
                             BN_CTX *ctx)
	{
	EC_POINT *ret=NULL;
	BIGNUM   *tmp_bn=NULL;

	if (!BN_hex2bn(&tmp_bn, buf))
		return NULL;

	ret = EC_POINT_bn2point(group, tmp_bn, point, ctx);

	BN_clear_free(tmp_bn);

	return ret;
	}
