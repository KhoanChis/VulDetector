int DH_size(const DH *dh)
{
    return (BN_num_bytes(dh->p));
}
