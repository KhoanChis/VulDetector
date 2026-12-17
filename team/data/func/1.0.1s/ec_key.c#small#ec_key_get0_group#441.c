const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key)
{
    return key->group;
}
