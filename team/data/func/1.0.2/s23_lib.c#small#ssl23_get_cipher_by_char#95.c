const SSL_CIPHER *ssl23_get_cipher_by_char(const unsigned char *p)
{
    const SSL_CIPHER *cp;

    cp = ssl3_get_cipher_by_char(p);
#ifndef OPENSSL_NO_SSL2
    if (cp == NULL)
        cp = ssl2_get_cipher_by_char(p);
#endif
    return (cp);
}
