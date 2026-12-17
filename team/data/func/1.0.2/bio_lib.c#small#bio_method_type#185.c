int BIO_method_type(const BIO *b)
{
    return b->method->type;
}
