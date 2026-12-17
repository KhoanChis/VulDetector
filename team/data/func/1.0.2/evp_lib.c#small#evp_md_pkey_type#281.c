int EVP_MD_pkey_type(const EVP_MD *md)
{
    return md->pkey_type;
}
