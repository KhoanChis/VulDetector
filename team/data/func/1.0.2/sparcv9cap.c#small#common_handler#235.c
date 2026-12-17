static void common_handler(int sig)
{
    siglongjmp(common_jmp, sig);
}
