int X509_REQ_set_version(X509_REQ *x, long version)
{
    if (x == NULL)
        return (0);
    return (ASN1_INTEGER_set(x->req_info->version, version));
}
