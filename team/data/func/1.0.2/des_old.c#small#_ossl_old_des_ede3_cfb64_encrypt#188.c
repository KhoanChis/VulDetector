void _ossl_old_des_ede3_cfb64_encrypt(unsigned char *in, unsigned char *out,
                                      long length, des_key_schedule ks1,
                                      des_key_schedule ks2,
                                      des_key_schedule ks3,
                                      _ossl_old_des_cblock *ivec, int *num,
                                      int enc)
{
    DES_ede3_cfb64_encrypt(in, out, length,
                           (DES_key_schedule *)ks1, (DES_key_schedule *)ks2,
                           (DES_key_schedule *)ks3, ivec, num, enc);
}
