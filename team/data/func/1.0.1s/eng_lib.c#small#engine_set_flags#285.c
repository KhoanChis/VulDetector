int ENGINE_set_flags(ENGINE *e, int flags)
{
    e->flags = flags;
    return 1;
}
