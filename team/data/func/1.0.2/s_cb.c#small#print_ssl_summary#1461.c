void print_ssl_summary(BIO *bio, SSL *s)
{
    const SSL_CIPHER *c;
    X509 *peer;
    /*
     * const char *pnam = SSL_is_server(s) ? "client" : "server";
     */
    BIO_printf(bio, "Protocol version: %s\n", SSL_get_version(s));
    print_raw_cipherlist(bio, s);
    c = SSL_get_current_cipher(s);
    BIO_printf(bio, "Ciphersuite: %s\n", SSL_CIPHER_get_name(c));
    do_print_sigalgs(bio, s, 0);
    peer = SSL_get_peer_certificate(s);
    if (peer) {
        int nid;
        BIO_puts(bio, "Peer certificate: ");
        X509_NAME_print_ex(bio, X509_get_subject_name(peer),
                           0, XN_FLAG_ONELINE);
        BIO_puts(bio, "\n");
        if (SSL_get_peer_signature_nid(s, &nid))
            BIO_printf(bio, "Hash used: %s\n", OBJ_nid2sn(nid));
    } else
        BIO_puts(bio, "No peer certificate\n");
    if (peer)
        X509_free(peer);
#ifndef OPENSSL_NO_EC
    ssl_print_point_formats(bio, s);
    if (SSL_is_server(s))
        ssl_print_curves(bio, s, 1);
    else
        ssl_print_tmp_key(bio, s);
#else
    if (!SSL_is_server(s))
        ssl_print_tmp_key(bio, s);
#endif
}
