ENGINE *ENGINE_get_default_ECDSA(void)
{
    return engine_table_select(&ecdsa_table, dummy_nid);
}
