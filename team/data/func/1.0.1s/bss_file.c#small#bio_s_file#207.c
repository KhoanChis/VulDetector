BIO_METHOD *BIO_s_file(void)
{
    return (&methods_filep);
}
