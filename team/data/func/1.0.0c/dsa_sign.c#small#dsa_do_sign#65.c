DSA_SIG * DSA_do_sign(const unsigned char *dgst, int dlen, DSA *dsa)
	{
	return dsa->meth->dsa_do_sign(dgst, dlen, dsa);
	}
