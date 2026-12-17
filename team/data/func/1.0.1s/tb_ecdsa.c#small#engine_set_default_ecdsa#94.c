int ENGINE_set_default_ECDSA(ENGINE *e)
{
    if (e->ecdsa_meth)
        return engine_table_register(&ecdsa_table,
                                     engine_unregister_all_ECDSA, e,
                                     &dummy_nid, 1, 1);
    return 1;
}
