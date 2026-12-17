DH *DHparams_dup(DH *dh)
{
    return ASN1_item_dup(ASN1_ITEM_rptr(DHparams), dh);
}
