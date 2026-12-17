int EVP_CIPHER_nid(const EVP_CIPHER *cipher)
{
    return cipher->nid;
}
