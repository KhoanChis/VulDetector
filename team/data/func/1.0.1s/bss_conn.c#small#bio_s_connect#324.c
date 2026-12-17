BIO_METHOD *BIO_s_connect(void)
{
    return (&methods_connectp);
}
