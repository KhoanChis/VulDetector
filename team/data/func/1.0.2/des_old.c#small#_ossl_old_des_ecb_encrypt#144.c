void _ossl_old_des_ecb_encrypt(_ossl_old_des_cblock *input,
                               _ossl_old_des_cblock *output,
                               des_key_schedule ks, int enc)
{
    DES_ecb_encrypt(input, output, (DES_key_schedule *)ks, enc);
}
