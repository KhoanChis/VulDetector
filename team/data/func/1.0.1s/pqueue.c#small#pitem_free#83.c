void pitem_free(pitem *item)
{
    if (item == NULL)
        return;

    OPENSSL_free(item);
}
