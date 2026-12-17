{
    DES_ede3_cbc_encrypt((unsigned char *)input, (unsigned char *)output,
                         length, (DES_key_schedule *)ks1,
                         (DES_key_schedule *)ks2, (DES_key_schedule *)ks3,
