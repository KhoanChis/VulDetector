BN_MONT_CTX *EC_GROUP_get_mont_data(const EC_GROUP *group)
{
    return EC_GROUP_VERSION(group) ? group->mont_data : NULL;
}
