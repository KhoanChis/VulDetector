int ENGINE_set_ECDSA(ENGINE *e, const ECDSA_METHOD *ecdsa_meth)
{
    e->ecdsa_meth = ecdsa_meth;
    return 1;
}
