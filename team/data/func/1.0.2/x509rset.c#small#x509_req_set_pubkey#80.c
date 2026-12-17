int X509_REQ_set_pubkey(X509_REQ *x, EVP_PKEY *pkey)
{
    if ((x == NULL) || (x->req_info == NULL))
        return (0);
    return (X509_PUBKEY_set(&x->req_info->pubkey, pkey));
}
