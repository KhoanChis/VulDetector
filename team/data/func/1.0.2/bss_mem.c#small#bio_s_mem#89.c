BIO_METHOD *BIO_s_mem(void)
{
    return (&mem_method);
}
