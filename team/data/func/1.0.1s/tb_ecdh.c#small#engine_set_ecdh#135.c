int ENGINE_set_ECDH(ENGINE *e, const ECDH_METHOD *ecdh_meth)
{
    e->ecdh_meth = ecdh_meth;
    return 1;
}
