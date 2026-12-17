int ec_GFp_simple_group_init(EC_GROUP *group)
{
    BN_init(&group->field);
    BN_init(&group->a);
    BN_init(&group->b);
    group->a_is_minus3 = 0;
    return 1;
}
