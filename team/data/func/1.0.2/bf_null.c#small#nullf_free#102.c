static int nullf_free(BIO *a)
{
    if (a == NULL)
        return (0);
    /*-
    a->ptr=NULL;
    a->init=0;
    a->flags=0;
    */
    return (1);
}
