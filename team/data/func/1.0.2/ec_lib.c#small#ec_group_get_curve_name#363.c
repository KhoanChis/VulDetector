int EC_GROUP_get_curve_name(const EC_GROUP *group)
{
    return group->curve_name;
}
