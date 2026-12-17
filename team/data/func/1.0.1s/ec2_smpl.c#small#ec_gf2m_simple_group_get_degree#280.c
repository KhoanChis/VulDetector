int ec_GF2m_simple_group_get_degree(const EC_GROUP *group)
{
    return BN_num_bits(&group->field) - 1;
}
