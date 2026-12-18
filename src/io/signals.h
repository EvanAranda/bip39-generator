#ifndef IO_SIGNALS_H
#define IO_SIGNALS_H

/*
 * Install handlers for SIGINT, SIGTERM, SIGHUP, and SIGQUIT. The handlers set
 * a stop flag and write a newline to stderr; callers should poll
 * signals_should_stop() at input boundaries and exit cleanly.
 *
 * SIGPIPE is ignored so output failures are reported instead of terminating
 * the process. SIGTSTP is ignored so a hidden password prompt is not left in
 * the background with echo disabled.
 */
void signals_install(void);

/* Returns nonzero after one of the handled termination signals was received. */
int signals_should_stop(void);

#endif
