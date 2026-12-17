int EC_GROUP_get_asn1_flag(const EC_GROUP *group)
{
    return group->asn1_flag & EC_GROUP_ASN1_FLAG_MASK;
}
