void _ossl_old_des_string_to_key(char *str, _ossl_old_des_cblock *key)
{
    DES_string_to_key(str, key);
}
