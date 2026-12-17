int ssl_get_handshake_digest(int idx, long *mask, const EVP_MD **md) 
{
	if (idx <0||idx>=SSL_MD_NUM_IDX) 
		{
		return 0;
		}
	if (ssl_handshake_digest_flag[idx]==0) return 0;
	*mask = ssl_handshake_digest_flag[idx];
	*md = ssl_digest_methods[idx];
	return 1;
}
