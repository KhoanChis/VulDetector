_STACK *sk_new_null(void)
{
    return sk_new((int (*)(const void *, const void *))0);
}
