static void mackey_free_gost(EVP_PKEY *pk)
{
    if (pk->pkey.ptr) {
        OPENSSL_free(pk->pkey.ptr);
    }
}
