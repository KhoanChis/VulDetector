const DH_METHOD *ENGINE_get_DH(const ENGINE *e)
{
    return e->dh_meth;
}
