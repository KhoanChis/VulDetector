void _ossl_old_des_xcbc_encrypt(_ossl_old_des_cblock *input,
                                _ossl_old_des_cblock *output, long length,
                                des_key_schedule schedule,
                                _ossl_old_des_cblock *ivec,
                                _ossl_old_des_cblock *inw,
                                _ossl_old_des_cblock *outw, int enc)
{
    DES_xcbc_encrypt((unsigned char *)input, (unsigned char *)output,
                     length, (DES_key_schedule *)schedule, ivec, inw, outw,
                     enc);
}
