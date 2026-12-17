unsigned long EVP_MD_flags(const EVP_MD *md)
{
#ifdef OPENSSL_FIPS
    const EVP_MD *fmd;
    fmd = evp_get_fips_md(md);
    if (fmd && fmd->flags & EVP_MD_FLAG_FIPS)
        return md->flags | EVP_MD_FLAG_FIPS;
#endif
    return md->flags;
}
