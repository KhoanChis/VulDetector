void _ossl_old_des_cfb64_encrypt(unsigned char *in, unsigned char *out,
                                 long length, des_key_schedule schedule,
                                 _ossl_old_des_cblock *ivec, int *num,
                                 int enc)
{
    DES_cfb64_encrypt(in, out, length, (DES_key_schedule *)schedule,
                      ivec, num, enc);
}
