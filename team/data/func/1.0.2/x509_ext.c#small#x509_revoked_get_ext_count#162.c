int X509_REVOKED_get_ext_count(X509_REVOKED *x)
{
    return (X509v3_get_ext_count(x->extensions));
}
