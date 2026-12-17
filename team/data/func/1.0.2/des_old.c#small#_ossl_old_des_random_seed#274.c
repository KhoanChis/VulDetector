void _ossl_old_des_random_seed(_ossl_old_des_cblock key)
{
    RAND_seed(key, sizeof(_ossl_old_des_cblock));
}
