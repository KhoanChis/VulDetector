int ENGINE_free(ENGINE *e)
{
    return engine_free_util(e, 1);
}
