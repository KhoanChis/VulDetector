X509_EXTENSION *X509_REVOKED_get_ext(X509_REVOKED *x, int loc)
{
    return (X509v3_get_ext(x->extensions, loc));
}
