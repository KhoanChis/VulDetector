BIO_METHOD *BIO_f_cipher(void)
{
    return (&methods_enc);
}
