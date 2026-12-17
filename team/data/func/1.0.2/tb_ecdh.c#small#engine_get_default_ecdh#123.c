ENGINE *ENGINE_get_default_ECDH(void)
{
    return engine_table_select(&ecdh_table, dummy_nid);
}
