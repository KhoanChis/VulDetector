static int hwcrhk_rsa_finish(RSA *rsa)
	{
	HWCryptoHook_RSAKeyHandle *hptr;

	hptr = RSA_get_ex_data(rsa, hndidx_rsa);
	if (hptr)
                {
                p_hwcrhk_RSAUnloadKey(*hptr, NULL);
                OPENSSL_free(hptr);
		RSA_set_ex_data(rsa, hndidx_rsa, NULL);
                }
	return 1;
	}
