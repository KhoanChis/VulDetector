static int linebuffer_gets(BIO *b, char *buf, int size)
{
    if (b->next_bio == NULL)
        return (0);
    return (BIO_gets(b->next_bio, buf, size));
}
