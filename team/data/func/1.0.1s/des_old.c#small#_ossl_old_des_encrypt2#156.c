void _ossl_old_des_encrypt2(DES_LONG *data, des_key_schedule ks, int enc)
{
    DES_encrypt2(data, (DES_key_schedule *)ks, enc);
}
