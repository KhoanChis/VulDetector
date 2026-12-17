const EVP_CIPHER *EVP_desx_cbc(void)
{
    return (&d_xcbc_cipher);
}
