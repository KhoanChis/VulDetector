int X509_REQ_set_subject_name(X509_REQ *x, X509_NAME *name)
{
    if ((x == NULL) || (x->req_info == NULL))
        return (0);
    return (X509_NAME_set(&x->req_info->subject, name));
}
