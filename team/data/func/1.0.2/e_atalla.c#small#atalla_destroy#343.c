static int atalla_destroy(ENGINE *e)
{
    free_ATALLA_LIBNAME();
    /*
     * Unload the atalla error strings so any error state including our
     * functs or reasons won't lead to a segfault (they simply get displayed
     * without corresponding string data because none will be found).
     */
    ERR_unload_ATALLA_strings();
    return 1;
}
