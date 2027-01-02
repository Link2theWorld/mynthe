// 用 C 把头文件里的每个动作都叫一遍：造核心、交配置、开起来、按包进出问一个域名、收掉。
// 参数是一个放东西的文件夹。电脑上、iPhone 模拟器里都能跑，不碰系统的网络设置。
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../../mynthe.h"

static atomic_int answered, wrong, replied;

static void say(void *me, const uint8_t *text, size_t len) {
  (void)me;
  if (memmem(text, len, "\"error\"", 7)) {
    printf("%.*s\n", (int)len, (const char *)text);
    wrong = 1;
  }
  answered++;
}

static int32_t whose(void *me, int32_t udp, const char *from, const char *to,
                     char *name, size_t room) {
  (void)me, (void)udp, (void)from, (void)to;
  strncpy(name, "com.example.app", room);
  return 10001;
}

// 问的是 53 端口，回来的也要从 53 端口来，而且有一条答案。
static void take(void *me, const mynthe_packet *packets, size_t count) {
  (void)me;
  for (size_t i = 0; i < count; i++) {
    const uint8_t *p = packets[i].data;
    if (packets[i].len > 40 && p[9] == 17 && p[21] == 53 && p[35] == 1)
      replied = 1;
  }
}

static int until(atomic_int *what, int want) {
  for (int n = 0; n < 500 && *what < want; n++) usleep(10000);
  return *what >= want;
}

// 一个 IPv4 的 UDP 包：从 10.117.0.1 问 10.117.0.2，a.example 的地址是什么。
static size_t question(uint8_t *to) {
  static const uint8_t dns[] = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                               "\x01" "a" "\x07" "example" "\x00\x00\x01\x00\x01";
  size_t dns_len = sizeof dns - 1, len = 28 + dns_len;
  const uint8_t head[28] = {0x45, 0, 0, (uint8_t)len, 0, 1, 0, 0, 64, 17, 0, 0,
                            10, 117, 0, 1, 10, 117, 0, 2,
                            0x9c, 0x40, 0, 53, 0, (uint8_t)(len - 20), 0, 0};
  memcpy(to, head, 28);
  memcpy(to + 28, dns, dns_len);
  uint32_t sum = 0;
  for (int i = 0; i < 20; i += 2) sum += (uint32_t)(to[i] << 8 | to[i + 1]);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  to[10] = (uint8_t)(~sum >> 8), to[11] = (uint8_t)~sum;
  return len;
}

int main(int argc, char **argv) {
  const char *home = argc > 1 ? argv[1] : ".";
  const char *asks[] = {
      "\"core.hello\",\"params\":{\"protocol\":{\"min\":1,\"max\":1}}",
      NULL,
      "\"config.apply\",\"params\":{\"source\":{\"whole\":{\"document\":"
      "\"dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['udp://192.0.2.53']}\\n"
      "rules: ['MATCH,REJECT']\\n\"}}}",
      "\"engine.start\"",
      "\"card.attach\",\"params\":{\"packets\":true,\"mtu\":1500,\"addresses\":[\"10.117.0.1/30\"]}",
  };
  int many = sizeof asks / sizeof *asks;
  for (int round = 0; round < 3; round++) {
    answered = replied = 0;
    mynthe_calls calls = {say, NULL, whose, take};
    mynthe *core = mynthe_open(&calls, NULL);
    if (!core) return puts("造不出来"), 1;
    char text[2048], init[1200];
    snprintf(init, sizeof init, "\"core.init\",\"params\":{\"home\":\"%s\"}", home);
    for (int i = 0; i < many; i++) {
      int len = snprintf(text, sizeof text, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":%s}", i + 1,
                         asks[i] ? asks[i] : init);
      if (mynthe_tell(core, (const uint8_t *)text, (size_t)len)) return puts("不收消息"), 2;
    }
    if (!until(&answered, many) || wrong) return puts("没有都答应"), 3;
    uint8_t packet[128];
    mynthe_packet one = {packet, question(packet)};
    if (mynthe_feed(core, &one, 1) != 1) return puts("不收报文"), 4;
    if (!until(&replied, 1)) return puts("问域名没有回音"), 5;
    mynthe_close(core);
  }
  return puts("都对"), 0;
}
