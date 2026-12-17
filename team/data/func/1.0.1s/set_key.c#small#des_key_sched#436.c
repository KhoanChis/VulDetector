int DES_key_sched(const_DES_cblock *key, DES_key_schedule *schedule)
{
    return (DES_set_key(key, schedule));
}
