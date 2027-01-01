// 用 C 造一个核心、说一句话、收掉。只看头文件和库对不对得上。
#include <stdio.h>
#include <string.h>

#include "../../mynthe.h"

static volatile int heard = 0;

static void say(void *me, const uint8_t *text, size_t len) {
  (void)me;
  if (len > 20 && memchr(text, '{', len)) heard = 1;
}

static int32_t whose(void *me, int32_t udp, const char *from, const char *to,
                     char *name, size_t room) {
  (void)me, (void)udp, (void)from, (void)to;
  strncpy(name, "com.example.app", room);
  return 10001;
}

int main(void) {
  mynthe_calls calls = {say, NULL, whose};
  mynthe *core = mynthe_open(&calls, NULL);
  if (!core) return puts("造不出来"), 1;
  const char *hello =
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"core.hello\","
      "\"params\":{\"protocol\":{\"min\":1,\"max\":1}}}";
  if (mynthe_tell(core, (const uint8_t *)hello, strlen(hello))) return 2;
  for (long spin = 0; !heard && spin < 2000000000; spin++) {
  }
  mynthe_close(core);
  return heard ? 0 : 3;
}
