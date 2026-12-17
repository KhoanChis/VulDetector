static int dh_param_encode(const EVP_PKEY *pkey, unsigned char **pder)
{
    return i2d_DHparams(pkey->pkey.dh, pder);
}
