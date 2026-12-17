char *BIO_get_callback_arg(const BIO *b)
{
    return b->cb_arg;
}
