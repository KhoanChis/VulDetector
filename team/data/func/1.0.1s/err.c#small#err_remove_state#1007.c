void ERR_remove_state(unsigned long pid)
{
    ERR_remove_thread_state(NULL);
}
