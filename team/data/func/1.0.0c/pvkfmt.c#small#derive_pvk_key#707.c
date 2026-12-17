static int derive_pvk_key(unsigned char *key, 
			const unsigned char *salt, unsigned int saltlen,
			const unsigned char *pass, int passlen)
	{
	EVP_MD_CTX mctx;
	EVP_MD_CTX_init(&mctx);
	EVP_DigestInit_ex(&mctx, EVP_sha1(), NULL);
	EVP_DigestUpdate(&mctx, salt, saltlen);
	EVP_DigestUpdate(&mctx, pass, passlen);
	EVP_DigestFinal_ex(&mctx, key, NULL);
	EVP_MD_CTX_cleanup(&mctx);
	return 1;
	}
