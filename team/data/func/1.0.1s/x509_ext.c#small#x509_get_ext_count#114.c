int X509_get_ext_count(X509 *x)
{
    return (X509v3_get_ext_count(x->cert_info->extensions));
}
