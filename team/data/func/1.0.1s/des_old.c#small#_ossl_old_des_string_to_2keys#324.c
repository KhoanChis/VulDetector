void _ossl_old_des_string_to_2keys(char *str, _ossl_old_des_cblock *key1,
                                   _ossl_old_des_cblock *key2)
{
    DES_string_to_2keys(str, key1, key2);
}
