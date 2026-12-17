static int null_free(BIO *a)
{
    if (a == NULL)
        return (0);
    return (1);
}
