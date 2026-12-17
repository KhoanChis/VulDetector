int sk_push(_STACK *st, void *data)
{
    return (sk_insert(st, data, st->num));
}
