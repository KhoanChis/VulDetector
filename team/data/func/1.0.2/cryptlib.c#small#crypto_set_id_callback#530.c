void CRYPTO_set_id_callback(unsigned long (*func) (void))
{
    id_callback = func;
}
