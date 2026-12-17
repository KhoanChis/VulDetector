void EC_KEY_set_flags(EC_KEY *key, int flags)
{
    key->flags |= flags;
}
