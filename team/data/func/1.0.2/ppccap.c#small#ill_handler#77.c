static void ill_handler(int sig)
{
    siglongjmp(ill_jmp, sig);
}
