int sk_unshift(_STACK *st, void *data)
{
    return (sk_insert(st, data, 0));
}
