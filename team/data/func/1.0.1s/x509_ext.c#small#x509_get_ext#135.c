X509_EXTENSION *X509_get_ext(X509 *x, int loc)
{
    return (X509v3_get_ext(x->cert_info->extensions, loc));
}
