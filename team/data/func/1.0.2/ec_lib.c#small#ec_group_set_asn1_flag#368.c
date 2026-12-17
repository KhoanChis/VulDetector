void EC_GROUP_set_asn1_flag(EC_GROUP *group, int flag)
{
    group->asn1_flag &= ~EC_GROUP_ASN1_FLAG_MASK;
    group->asn1_flag |= flag & EC_GROUP_ASN1_FLAG_MASK;
}
