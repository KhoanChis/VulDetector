static void *ecdh_data_new(void)
{
    return (void *)ECDH_DATA_new_method(NULL);
}
