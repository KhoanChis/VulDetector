int EVP_CIPHER_block_size(const EVP_CIPHER *e)
{
    return e->block_size;
}
