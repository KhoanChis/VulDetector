int _ossl_old_des_set_key(_ossl_old_des_cblock *key,
                          des_key_schedule schedule)
{
    return DES_set_key(key, (DES_key_schedule *)schedule);
}
