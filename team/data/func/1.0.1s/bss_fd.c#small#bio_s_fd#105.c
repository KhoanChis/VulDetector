BIO_METHOD *BIO_s_fd(void)
{
    return (&methods_fdp);
}
