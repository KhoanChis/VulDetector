void _ossl_old_des_encrypt(DES_LONG *data, des_key_schedule ks, int enc)
{
    DES_encrypt1(data, (DES_key_schedule *)ks, enc);
}
