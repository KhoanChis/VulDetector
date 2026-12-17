const SSL_CIPHER *ssl23_get_cipher(unsigned int u)
{
    unsigned int uu = ssl3_num_ciphers();

    if (u < uu)
        return (ssl3_get_cipher(u));
    else
#ifndef OPENSSL_NO_SSL2
        return (ssl2_get_cipher(u - uu));
#else
        return (NULL);
#endif
}
