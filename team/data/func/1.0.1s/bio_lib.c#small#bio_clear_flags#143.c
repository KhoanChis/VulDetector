void BIO_clear_flags(BIO *b, int flags)
{
    b->flags &= ~flags;
}
