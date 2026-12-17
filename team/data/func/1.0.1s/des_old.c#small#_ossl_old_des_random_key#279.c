void _ossl_old_des_random_key(_ossl_old_des_cblock ret)
{
    DES_random_key((DES_cblock *)ret);
}
