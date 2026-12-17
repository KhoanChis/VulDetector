	HMAC_CTX_init(&hmac);
	if (!HMAC_Init_ex(&hmac, key, md_size, md_type, NULL)
    		|| !HMAC_Update(&hmac, p12->authsafes->d.data->data,
