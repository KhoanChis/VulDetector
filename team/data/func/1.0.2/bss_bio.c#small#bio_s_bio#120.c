BIO_METHOD *BIO_s_bio(void)
{
    return &methods_biop;
}
