void _ossl_old_des_ede3_cbc_encrypt(_ossl_old_des_cblock *input,
                                    _ossl_old_des_cblock *output, long length,
                                    des_key_schedule ks1,
                                    des_key_schedule ks2,
                                    des_key_schedule ks3,
                                    _ossl_old_des_cblock *ivec, int enc)
{
    DES_ede3_cbc_encrypt((unsigned char *)input, (unsigned char *)output,
                         length, (DES_key_schedule *)ks1,
                         (DES_key_schedule *)ks2, (DES_key_schedule *)ks3,
                         ivec, enc);
}
