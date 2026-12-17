int BIO_test_flags(const BIO *b, int flags)
{
    return (b->flags & flags);
}
