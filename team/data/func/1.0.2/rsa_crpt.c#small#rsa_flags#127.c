int RSA_flags(const RSA *r)
{
    return ((r == NULL) ? 0 : r->meth->flags);
}
