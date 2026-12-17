void ENGINE_register_all_STORE()
{
    ENGINE *e;

    for (e = ENGINE_get_first(); e; e = ENGINE_get_next(e))
        ENGINE_register_STORE(e);
}
