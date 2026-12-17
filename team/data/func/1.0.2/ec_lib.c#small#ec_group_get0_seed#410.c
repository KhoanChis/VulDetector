unsigned char *EC_GROUP_get0_seed(const EC_GROUP *group)
{
    return group->seed;
}
