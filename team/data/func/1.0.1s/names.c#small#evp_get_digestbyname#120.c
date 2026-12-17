const EVP_MD *EVP_get_digestbyname(const char *name)
{
    const EVP_MD *cp;

    cp = (const EVP_MD *)OBJ_NAME_get(name, OBJ_NAME_TYPE_MD_METH);
    return (cp);
}
