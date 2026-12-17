int X509_CRL_get_ext_count(X509_CRL *x)
{
    return (X509v3_get_ext_count(x->crl->extensions));
}
