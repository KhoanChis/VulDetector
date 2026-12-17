void _ossl_old_des_decrypt3(DES_LONG *data, des_key_schedule ks1,
                            des_key_schedule ks2, des_key_schedule ks3)
{
    DES_decrypt3(data, (DES_key_schedule *)ks1, (DES_key_schedule *)ks2,
                 (DES_key_schedule *)ks3);
}
