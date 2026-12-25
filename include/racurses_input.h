#ifndef RA_CURSES_INPUT_H
#define RA_CURSES_INPUT_H

#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <argus_parser.h>

/* A hung-up PTY can report both POLLIN and POLLHUP indefinitely. Give the
 * hangup precedence and request the same orderly shutdown as an interactive
 * quit. racompare also uses a separate flag to stop its display loop. */
static inline int
RaCursesInputReady(struct ArgusParserStruct *parser, int timeout_ms, int *close_down)
{
   struct pollfd keyboard = { STDIN_FILENO, POLLIN, 0 };
   int status = poll(&keyboard, 1, timeout_ms);

   if (status < 0 && (errno == EINTR || errno == EAGAIN))
      return 0;
   if (status < 0 || (keyboard.revents & (POLLHUP | POLLERR | POLLNVAL))) {
      parser->RaParseDone = 1;
      if (close_down != NULL)
         *close_down = 1;
      return 0;
   }
   return (keyboard.revents & POLLIN) != 0;
}

#endif
