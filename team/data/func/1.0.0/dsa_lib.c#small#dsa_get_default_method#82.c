const DSA_METHOD *DSA_get_default_method(void)
	{
	if(!default_DSA_method)
		default_DSA_method = DSA_OpenSSL();
	return default_DSA_method;
	}
