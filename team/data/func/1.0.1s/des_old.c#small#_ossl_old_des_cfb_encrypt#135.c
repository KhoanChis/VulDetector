void _ossl_old_des_cfb_encrypt(unsigned char *in, unsigned char *out,
                               int numbits, long length,
                               des_key_schedule schedule,
                               _ossl_old_des_cblock *ivec, int enc)
{
    DES_cfb_encrypt(in, out, numbits, length,
                    (DES_key_schedule *)schedule, ivec, enc);
}
