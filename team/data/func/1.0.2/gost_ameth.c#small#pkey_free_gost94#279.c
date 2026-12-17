static void pkey_free_gost94(EVP_PKEY *key)
{
    if (key->pkey.dsa) {
        DSA_free(key->pkey.dsa);
    }
}
