static int nullf_new(BIO *bi)
{
    bi->init = 1;
    bi->ptr = NULL;
    bi->flags = 0;
    return (1);
}
