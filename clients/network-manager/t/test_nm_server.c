/* callback-only loopback server for unprivileged D-Bus test */
#include "qlinq_vpn.h"
#include "nm_settings.h"

#include <openssl/crypto.h>
#include <signal.h>
#include <stdio.h>

static volatile sig_atomic_t stop_requested;

static void on_signal(int signal_number) {
  (void)signal_number;
  stop_requested = 1;
}

int main(int argc, char **argv) {
  if (argc != 3)
    return 1;
  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_SERVER);
  cfg.configure_os_network = false;
  cfg.multipath = false;
  cfg.fwmark = 0;
  snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
  if (!nm_parse_u16(argv[2], 1, UINT16_MAX, &cfg.port) ||
      !qlinq_vpn_load_key(argv[1], cfg.key))
    return 1;
  struct sigaction action = {0};
  action.sa_handler = on_signal;
  sigaction(SIGTERM, &action, NULL);
  sigaction(SIGINT, &action, NULL);
  char error[256] = {0};
  int rc = qlinq_vpn_run(&cfg, &stop_requested, error, sizeof(error));
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  if (rc)
    fprintf(stderr, "test server: %s\n", error);
  return rc ? 1 : 0;
}
