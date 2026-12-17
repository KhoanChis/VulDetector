int ENGINE_set_STORE(ENGINE *e, const STORE_METHOD *store_meth)
{
    e->store_meth = store_meth;
    return 1;
}
