static void pkey_free_gost01(EVP_PKEY *key)
{
    if (key->pkey.ec) {
        EC_KEY_free(key->pkey.ec);
    }
}
