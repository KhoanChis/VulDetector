const RSA_METHOD *RSA_get_method(const RSA *rsa)
{
    return rsa->meth;
}
