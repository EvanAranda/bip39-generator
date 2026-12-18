#include "io/signals.h"

#include <errno.h>
#include <signal.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested = 0;

static void handle_signal(int sig)
{
    static const char newline = '\n';
    int saved_errno = errno;
    ssize_t written;

    (void)sig;
    stop_requested = 1;
    written = write(STDERR_FILENO, &newline, 1);
    (void)written;
    errno = saved_errno;
}

void signals_install(void)
{
    struct sigaction sa;

    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGHUP, &sa, NULL);
    (void)sigaction(SIGQUIT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
    (void)signal(SIGTSTP, SIG_IGN);
}

int signals_should_stop(void)
{
    return stop_requested != 0;
}
