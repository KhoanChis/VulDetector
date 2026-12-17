const ECDH_METHOD *ENGINE_get_ECDH(const ENGINE *e)
{
    return e->ecdh_meth;
}
