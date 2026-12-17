static void print_chain_flags(BIO *out, SSL *s, int flags)
{
    struct chain_flags *ctmp = chain_flags_list;
    while (ctmp->name) {
        BIO_printf(out, "\t%s: %s\n", ctmp->name,
                   flags & ctmp->flag ? "OK" : "NOT OK");
        ctmp++;
    }
    BIO_printf(out, "\tSuite B: ");
    if (SSL_set_cert_flags(s, 0) & SSL_CERT_FLAG_SUITEB_128_LOS)
        BIO_puts(out, flags & CERT_PKEY_SUITEB ? "OK\n" : "NOT OK\n");
    else
        BIO_printf(out, "not tested\n");
}
