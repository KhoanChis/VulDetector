int _ossl_old_des_read_2passwords(_ossl_old_des_cblock *key1,
                                  _ossl_old_des_cblock *key2,
                                  const char *prompt, int verify)
{
    return DES_read_2passwords(key1, key2, prompt, verify);
}
