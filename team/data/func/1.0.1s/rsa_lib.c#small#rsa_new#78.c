RSA *RSA_new(void)
{
    RSA *r = RSA_new_method(NULL);

    return r;
}
