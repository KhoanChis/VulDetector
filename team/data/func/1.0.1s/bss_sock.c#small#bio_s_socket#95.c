BIO_METHOD *BIO_s_socket(void)
{
    return (&methods_sockp);
}
