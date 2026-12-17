const ECDSA_METHOD *ENGINE_get_ECDSA(const ENGINE *e)
{
    return e->ecdsa_meth;
}
