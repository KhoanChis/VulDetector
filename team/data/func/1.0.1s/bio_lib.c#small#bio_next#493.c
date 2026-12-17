BIO *BIO_next(BIO *b)
{
    if (!b)
        return NULL;
    return b->next_bio;
}
