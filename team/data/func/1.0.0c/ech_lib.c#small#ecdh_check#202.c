ECDH_DATA *ecdh_check(EC_KEY *key)
	{
	ECDH_DATA *ecdh_data;
 
	void *data = EC_KEY_get_key_method_data(key, ecdh_data_dup,
					ecdh_data_free, ecdh_data_free);
	if (data == NULL)
	{
		ecdh_data = (ECDH_DATA *)ecdh_data_new();
		if (ecdh_data == NULL)
			return NULL;
		EC_KEY_insert_key_method_data(key, (void *)ecdh_data,
			ecdh_data_dup, ecdh_data_free, ecdh_data_free);
	}
	else
		ecdh_data = (ECDH_DATA *)data;
	

	return ecdh_data;
	}
