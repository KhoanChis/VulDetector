int _ossl_old_des_is_weak_key(_ossl_old_des_cblock *key)
{
    return DES_is_weak_key(key);
}
