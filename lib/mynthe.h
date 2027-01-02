// Mynthe as a library: one core inside the app's own process.
//
// Messages are the same JSON-RPC text the desktop core speaks, one message per
// call, without length prefixes or tokens. Nothing here ever exits the process.
#ifndef MYNTHE_H
#define MYNTHE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mynthe mynthe;

enum {
  MYNTHE_GUARD_DONE = 0,   // protected, will not loop back into the tunnel
  MYNTHE_GUARD_LATER = 1,  // no VPN right now; connect anyway, replaced once one is up
  MYNTHE_GUARD_NEVER = 2,  // could not protect it: this connection is given up
};

typedef struct {
  const uint8_t *data;
  size_t len;
} mynthe_packet;

// All of these are called from many threads at once. They must return soon, and
// must not call mynthe_close.
typedef struct {
  // An answer or an event. `text` is only valid during the call.
  void (*say)(void *me, const uint8_t *text, size_t len);
  // A socket is about to connect or send. NULL means nothing to protect.
  int32_t (*guard)(void *me, int32_t socket);
  // Whose connection is this? Write the package name (zero terminated, at most
  // `room` bytes) and return the user id, or a negative number when unknown.
  // Addresses look like "10.117.0.1:40000" or "[fdfe::1]:40000". May be NULL.
  int32_t (*whose)(void *me, int32_t udp, const char *from, const char *to,
                   char *name, size_t room);
  // IP packets to put into the tunnel, only valid during the call. Only used
  // after card.attach with {"packets":true}. May be NULL.
  void (*send)(void *me, const mynthe_packet *packets, size_t count);
} mynthe_calls;

// Returns NULL when it cannot start. `me` is handed back to every call.
mynthe *mynthe_open(const mynthe_calls *calls, void *me);

// Queues one message and returns at once.
// 0 taken, 1 too many waiting, 2 too long, 3 already stopped.
int32_t mynthe_tell(const mynthe *core, const uint8_t *text, size_t len);

// Hands over IP packets read from the tunnel and returns at once. Only used
// after card.attach with {"packets":true}. Returns how many were taken, the
// rest did not fit and are dropped; negative when there is no such card.
int32_t mynthe_feed(const mynthe *core, const mynthe_packet *packets,
                    size_t count);

// Stops everything within a second and gives back every descriptor. After it
// returns, none of the calls above happens again.
void mynthe_close(mynthe *core);

#ifdef __cplusplus
}
#endif

#endif
