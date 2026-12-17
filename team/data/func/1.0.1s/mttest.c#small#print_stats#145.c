static void print_stats(BIO *bio, SSL_CTX *ctx)
{
    BIO_printf(bio, "%4ld items in the session cache\n",
	       SSL_CTX_sess_number(ctx));
    BIO_printf(bio, "%4d client connects (SSL_connect())\n",
	       SSL_CTX_sess_connect(ctx));
    BIO_printf(bio, "%4d client connects that finished\n",
	       SSL_CTX_sess_connect_good(ctx));
    BIO_printf(bio, "%4d server connects (SSL_accept())\n",
	       SSL_CTX_sess_accept(ctx));
    BIO_printf(bio, "%4d server connects that finished\n",
	       SSL_CTX_sess_accept_good(ctx));
    BIO_printf(bio, "%4d session cache hits\n", SSL_CTX_sess_hits(ctx));
    BIO_printf(bio, "%4d session cache misses\n", SSL_CTX_sess_misses(ctx));
    BIO_printf(bio, "%4d session cache timeouts\n", SSL_CTX_sess_timeouts(ctx));
}
