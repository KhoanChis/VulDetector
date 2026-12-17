X509_EXTENSION *X509_CRL_get_ext(X509_CRL *x, int loc)
{
    return (X509v3_get_ext(x->crl->extensions, loc));
}
