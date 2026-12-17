static void recsig(int i)
{
    longjmp(save, 1);
# ifdef LINT
    i = i;
# endif
}
