RAND_METHOD *RAND_SSLeay(void)
{
    return (&rand_ssleay_meth);
}
