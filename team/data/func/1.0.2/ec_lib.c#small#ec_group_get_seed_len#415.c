size_t EC_GROUP_get_seed_len(const EC_GROUP *group)
{
    return group->seed_len;
}
