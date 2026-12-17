void ENGINE_unregister_STORE(ENGINE *e)
{
    engine_table_unregister(&store_table, e);
}
