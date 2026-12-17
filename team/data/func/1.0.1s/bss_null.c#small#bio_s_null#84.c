BIO_METHOD *BIO_s_null(void)
{
    return (&null_method);
}
