/*
 * netmon.c - Lightweight, high-performance Linux Network Activity & Health Monitor
 *
 * Implements:
 *  - Interface stats collection from /proc/net/dev
 *  - Operational status from /sys/class/net/<iface>/operstate
 *  - Network availability probe via non-blocking TCP connect to DNS servers
 *  - Periodic monitoring with precise delta rate calculations
 *  - Bandwidth threshold breach detection and alerting
 *  - ANSI-colored terminal dashboard and alert logging
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #define strcasecmp _stricmp
  #define sleep_sec(x) Sleep((DWORD)((x) * 1000))
  typedef int socklen_t;
#else
  #include <unistd.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <sys/select.h>
  #define sleep_sec(x) do { \
      struct timespec _req; \
      _req.tv_sec = (time_t)(x); \
      _req.tv_nsec = (long)(((x) - _req.tv_sec) * 1e9); \
      nanosleep(&_req, NULL); \
  } while (0)
  #define closesocket close
#endif

#define MAX_INTERFACES 64
#define IFNAME_LEN 32
#define ALERT_LOG_FILE "netmon_alerts.log"
#define DEFAULT_THRESHOLD_BYTES_SEC (10ULL * 1024ULL * 1024ULL) /* 10 MB/s */

static char g_proc_path[256] = "/proc";
static volatile sig_atomic_t g_running = 1;

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}

typedef struct {
    char name[IFNAME_LEN];
    uint64_t rx_bytes;
    uint64_t rx_packets;
    uint64_t rx_errs;
    uint64_t rx_drop;
    uint64_t tx_bytes;
    uint64_t tx_packets;
    uint64_t tx_errs;
    uint64_t tx_drop;
    char operstate[16];
    bool is_up;
} InterfaceRaw;

typedef struct {
    char name[IFNAME_LEN];
    double rx_rate_sec;
    double tx_rate_sec;
    uint64_t session_rx;
    uint64_t session_tx;
    char operstate[16];
    bool is_up;
} InterfaceDelta;

typedef struct {
    char status[16]; /* "ONLINE", "DEGRADED", "OFFLINE" */
    double latency_ms;
    char target[32];
    bool is_online;
} Availability;

/* Human-readable formatting helper */
static void format_bytes(double bytes, bool is_rate, char *buf, size_t buf_sz) {
    const char *suffix = is_rate ? "/s" : "";
    const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    int idx = 0;
    while (bytes >= 1024.0 && idx < 4) {
        bytes /= 1024.0;
        idx++;
    }
    snprintf(buf, buf_sz, "%6.2f %s%s", bytes, units[idx], suffix);
}

/* Parse /sys/class/net/<iface>/operstate */
static void get_operstate(const char *ifname, char *out, size_t out_sz, bool *is_up) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", ifname);
    FILE *f = fopen(path, "r");
    *is_up = false;
    strncpy(out, "unknown", out_sz - 1);
    out[out_sz - 1] = '\0';
    if (!f) return;

    if (fgets(out, (int)out_sz, f)) {
        size_t len = strlen(out);
        while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) {
            out[--len] = '\0';
        }
        if (strcasecmp(out, "up") == 0) {
            *is_up = true;
        }
    }
    fclose(f);
}

/* Parse /proc/net/dev */
static int read_proc_net_dev(InterfaceRaw *ifaces, int max_cnt) {
    char dev_path[512];
    snprintf(dev_path, sizeof(dev_path), "%s/net/dev", g_proc_path);
    FILE *f = fopen(dev_path, "r");
    if (!f) return -1;

    char line[512];
    /* Skip 2 header lines */
    if (!fgets(line, sizeof(line), f) || !fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }

    int count = 0;
    while (fgets(line, sizeof(line), f) && count < max_cnt) {
        char *colon = strchr(line, ':');
        if (!colon) continue;

        *colon = '\0';
        char *name_start = line;
        while (*name_start == ' ') name_start++;

        InterfaceRaw *cur = &ifaces[count];
        memset(cur, 0, sizeof(*cur));
        strncpy(cur->name, name_start, IFNAME_LEN - 1);

        char *stats_start = colon + 1;
        unsigned long long dummy;
        unsigned long long r_b, r_p, r_e, r_d;
        unsigned long long t_b, t_p, t_e, t_d;

        int parsed = sscanf(stats_start,
            "%llu %llu %llu %llu %llu %llu %llu %llu "
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &r_b, &r_p, &r_e, &r_d,
            &dummy, &dummy, &dummy, &dummy,
            &t_b, &t_p, &t_e, &t_d,
            &dummy, &dummy, &dummy, &dummy);

        if (parsed >= 12) {
            cur->rx_bytes = (uint64_t)r_b;
            cur->rx_packets = (uint64_t)r_p;
            cur->rx_errs = (uint64_t)r_e;
            cur->rx_drop = (uint64_t)r_d;
            cur->tx_bytes = (uint64_t)t_b;
            cur->tx_packets = (uint64_t)t_p;
            cur->tx_errs = (uint64_t)t_e;
            cur->tx_drop = (uint64_t)t_d;

            get_operstate(cur->name, cur->operstate, sizeof(cur->operstate), &cur->is_up);
            count++;
        }
    }

    fclose(f);
    return count;
}

/* Probe network availability via non-blocking TCP connect */
static Availability check_network_availability(void) {
    Availability av;
    memset(&av, 0, sizeof(av));
    strncpy(av.status, "OFFLINE", sizeof(av.status) - 1);
    av.is_online = false;
    av.latency_ms = -1.0;

    const char *probe_ips[] = {"1.1.1.1", "8.8.8.8", "9.9.9.9"};
    int num_ips = 3;

    for (int i = 0; i < num_ips; i++) {
#ifdef _WIN32
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) continue;
        u_long mode = 1;
        ioctlsocket(sock, FIONBIO, &mode);
#else
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;
        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        inet_pton(AF_INET, probe_ips[i], &addr.sin_addr);

        clock_t t_start = clock();
        int res = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        bool ok = false;

        if (res == 0) {
            ok = true;
        } else {
            fd_set write_fds;
            FD_ZERO(&write_fds);
            FD_SET(sock, &write_fds);
            struct timeval tv;
            tv.tv_sec = 0;
            tv.tv_usec = 800000; /* 800 ms timeout */
            int sret = select((int)sock + 1, NULL, &write_fds, NULL, &tv);
            if (sret > 0) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0 && err == 0) {
                    ok = true;
                }
            }
        }

        clock_t t_end = clock();
        closesocket(sock);

        if (ok) {
            double elapsed = ((double)(t_end - t_start) / CLOCKS_PER_SEC) * 1000.0;
            strncpy(av.status, "ONLINE", sizeof(av.status) - 1);
            av.latency_ms = elapsed;
            snprintf(av.target, sizeof(av.target), "%s:53", probe_ips[i]);
            av.is_online = true;
            return av;
        }
    }

    return av;
}

/* Human-readable string size parser: parses "10MB/s", "500KB", "2GB" into integer bytes */
static uint64_t parse_size_string(const char *str) {
    if (!str || !*str) return 0;
    while (*str == ' ' || *str == '\t') str++;
    char *end = NULL;
    double val = strtod(str, &end);
    if (val < 0.0) val = 0.0;
    if (!end || end == str) return (uint64_t)val;

    while (*end == ' ' || *end == '\t') end++;
    char u = *end;
    if (u >= 'a' && u <= 'z') u -= 32; /* uppercase */

    uint64_t mult = 1ULL;
    if (u == 'K') mult = 1024ULL;
    else if (u == 'M') mult = 1024ULL * 1024ULL;
    else if (u == 'G') mult = 1024ULL * 1024ULL * 1024ULL;
    else if (u == 'T') mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;

    return (uint64_t)(val * mult);
}

/* Parse Linux default gateway from /proc/net/route */
static bool get_default_gateway(char *gw_ip_out, size_t gw_ip_sz) {
    char route_path[512];
    snprintf(route_path, sizeof(route_path), "%s/net/route", g_proc_path);
    FILE *f = fopen(route_path, "r");
    if (!f) return false;
    char line[256];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return false; }
    while (fgets(line, sizeof(line), f)) {
        char iface[32], dest[32], gw[32];
        if (sscanf(line, "%31s %31s %31s", iface, dest, gw) >= 3) {
            if (strcmp(dest, "00000000") == 0 && strcmp(gw, "00000000") != 0) {
                unsigned long gw_hex = strtoul(gw, NULL, 16);
                struct in_addr addr;
#ifdef _WIN32
                addr.S_un.S_addr = (u_long)gw_hex;
#else
                addr.s_addr = (in_addr_t)gw_hex;
#endif
                const char *res = inet_ntop(AF_INET, &addr, gw_ip_out, (socklen_t)gw_ip_sz);
                fclose(f);
                return (res != NULL);
            }
        }
    }
    fclose(f);
    return false;
}

/* Debouncing state for alerts */
static time_t g_last_alert_time = 0;
#define ALERT_COOLDOWN_SEC 10

/* Log alert to file with cooldown debouncing */
static bool trigger_alert(const char *ifname, double rate_bytes_sec, double threshold_bytes_sec) {
    time_t now = time(NULL);
    if (g_last_alert_time > 0 && (now - g_last_alert_time) < ALERT_COOLDOWN_SEC) {
        return false; /* Debounced / in cooldown */
    }
    g_last_alert_time = now;

    char rate_str[32], thresh_str[32];
    format_bytes(rate_bytes_sec, true, rate_str, sizeof(rate_str));
    format_bytes(threshold_bytes_sec, true, thresh_str, sizeof(thresh_str));

    struct tm *tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);

    /* Append to file */
    FILE *log = fopen(ALERT_LOG_FILE, "a");
    if (log) {
        fprintf(log, "%s [CRITICAL] Interface [%s] Throughput exceeded threshold: %s >= %s\n",
                time_buf, ifname, rate_str, thresh_str);
        fclose(log);
    }
    return true;
}

int main(int argc, char *argv[]) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    double interval_sec = 1.0;
    uint64_t threshold_bytes_sec = DEFAULT_THRESHOLD_BYTES_SEC;
    char target_iface[IFNAME_LEN] = {0};
    int max_count = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            interval_sec = atof(argv[++i]);
            if (interval_sec < 0.1) interval_sec = 0.1;
        } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            threshold_bytes_sec = parse_size_string(argv[++i]);
        } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            strncpy(target_iface, argv[++i], sizeof(target_iface) - 1);
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            max_count = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            strncpy(g_proc_path, argv[++i], sizeof(g_proc_path) - 1);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [-i interval] [-t threshold] [-d interface] [-c count] [-p proc_path]\n", argv[0]);
            printf("  -i  Polling interval in seconds (default: 1.0)\n");
            printf("  -t  Alert threshold (e.g. 10MB/s, 500KB/s; default: 10MB/s)\n");
            printf("  -d  Monitor specific interface (e.g. eth0)\n");
            printf("  -c  Exit after N iterations (0 = infinite)\n");
            printf("  -p  Custom /proc mount path (default: /proc)\n");
            return 0;
        }
    }

    const char *env_proc = getenv("NETMON_PROC_PATH");
    if (env_proc && strcmp(g_proc_path, "/proc") == 0) {
        strncpy(g_proc_path, env_proc, sizeof(g_proc_path) - 1);
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    InterfaceRaw prev_stats[MAX_INTERFACES];
    InterfaceRaw base_stats[MAX_INTERFACES];
    int prev_count = read_proc_net_dev(prev_stats, MAX_INTERFACES);

    if (prev_count < 0) {
        fprintf(stderr, "Error: Unable to open /proc/net/dev (Linux kernel file not found).\n");
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    memcpy(base_stats, prev_stats, sizeof(prev_stats));

    printf("Starting Linux Network Monitor...\n");
    sleep_sec(interval_sec);

    int iteration = 0;
    while (g_running) {
        InterfaceRaw curr_stats[MAX_INTERFACES];
        int curr_count = read_proc_net_dev(curr_stats, MAX_INTERFACES);
        if (curr_count < 0) break;

        Availability av = check_network_availability();
        char gw_ip[64] = "None";
        bool gw_found = get_default_gateway(gw_ip, sizeof(gw_ip));

        /* Print Dashboard */
        printf("\033[2J\033[H"); /* Clear screen */
        printf("\033[1;36m======================================================================================\033[0m\n");
        printf("\033[1;36m              LINUX NETWORK MONITOR (C99 NATIVE) - INTERFACE & TRAFFIC                \033[0m\n");
        printf("\033[1;36m======================================================================================\033[0m\n");

        if (av.is_online) {
            printf(" Network Availability: \033[1;32m● ONLINE\033[0m (latency: %.1f ms via %s) | Gateway: %s\n",
                   av.latency_ms, av.target, gw_found ? gw_ip : "None");
        } else {
            printf(" Network Availability: \033[1;31m✖ %s\033[0m | Gateway: %s\n",
                   av.status, gw_found ? gw_ip : "None");
        }
        printf("\033[1;36m--------------------------------------------------------------------------------------\033[0m\n");
        printf(" %-12s %-8s %-15s %-15s %-14s %-14s\n",
               "Interface", "State", "RX Rate", "TX Rate", "Session RX", "Session TX");

        double total_rx_rate = 0, total_tx_rate = 0;
        bool alert_triggered = false;
        char alert_msg[256] = {0};

        for (int i = 0; i < curr_count; i++) {
            if (target_iface[0] != '\0' && strcmp(curr_stats[i].name, target_iface) != 0) {
                continue;
            }
            if (target_iface[0] == '\0' && strcmp(curr_stats[i].name, "lo") == 0) {
                continue; /* Skip loopback by default */
            }

            /* Find matching previous */
            uint64_t prev_rx = curr_stats[i].rx_bytes;
            uint64_t prev_tx = curr_stats[i].tx_bytes;
            uint64_t base_rx = curr_stats[i].rx_bytes;
            uint64_t base_tx = curr_stats[i].tx_bytes;

            for (int j = 0; j < prev_count; j++) {
                if (strcmp(curr_stats[i].name, prev_stats[j].name) == 0) {
                    prev_rx = prev_stats[j].rx_bytes;
                    prev_tx = prev_stats[j].tx_bytes;
                    break;
                }
            }
            for (int j = 0; j < prev_count; j++) {
                if (strcmp(curr_stats[i].name, base_stats[j].name) == 0) {
                    base_rx = base_stats[j].rx_bytes;
                    base_tx = base_stats[j].tx_bytes;
                    break;
                }
            }

            double rx_rate = 0.0;
            if (curr_stats[i].rx_bytes >= prev_rx) {
                rx_rate = (double)(curr_stats[i].rx_bytes - prev_rx) / interval_sec;
            } else if (prev_rx <= 0xFFFFFFFFULL) {
                /* 32-bit counter wrap */
                rx_rate = (double)((curr_stats[i].rx_bytes + 0x100000000ULL) - prev_rx) / interval_sec;
            }

            double tx_rate = 0.0;
            if (curr_stats[i].tx_bytes >= prev_tx) {
                tx_rate = (double)(curr_stats[i].tx_bytes - prev_tx) / interval_sec;
            } else if (prev_tx <= 0xFFFFFFFFULL) {
                /* 32-bit counter wrap */
                tx_rate = (double)((curr_stats[i].tx_bytes + 0x100000000ULL) - prev_tx) / interval_sec;
            }

            uint64_t sess_rx = (curr_stats[i].rx_bytes >= base_rx) ?
                (curr_stats[i].rx_bytes - base_rx) : 0;
            uint64_t sess_tx = (curr_stats[i].tx_bytes >= base_tx) ?
                (curr_stats[i].tx_bytes - base_tx) : 0;

            total_rx_rate += rx_rate;
            total_tx_rate += tx_rate;

            char rx_rate_s[32], tx_rate_s[32], sess_rx_s[32], sess_tx_s[32];
            format_bytes(rx_rate, true, rx_rate_s, sizeof(rx_rate_s));
            format_bytes(tx_rate, true, tx_rate_s, sizeof(tx_rate_s));
            format_bytes((double)sess_rx, false, sess_rx_s, sizeof(sess_rx_s));
            format_bytes((double)sess_tx, false, sess_tx_s, sizeof(sess_tx_s));

            const char *state_color = curr_stats[i].is_up ? "\033[1;32m" : "\033[1;31m";
            printf(" %-12s %s%-8s\033[0m %-15s %-15s %-14s %-14s\n",
                   curr_stats[i].name, state_color, curr_stats[i].operstate,
                   rx_rate_s, tx_rate_s, sess_rx_s, sess_tx_s);

            /* Check threshold breach */
            double iface_total_rate = rx_rate + tx_rate;
            if (iface_total_rate >= (double)threshold_bytes_sec) {
                alert_triggered = true;
                bool logged = trigger_alert(curr_stats[i].name, iface_total_rate, (double)threshold_bytes_sec);
                char cur_act_s[32];
                format_bytes(iface_total_rate, true, cur_act_s, sizeof(cur_act_s));
                snprintf(alert_msg, sizeof(alert_msg),
                         "CRITICAL: %s activity (%s) crossed threshold!%s",
                         curr_stats[i].name, cur_act_s, logged ? " [Logged]" : " [Debounced]");
            }
        }

        printf("\033[1;36m--------------------------------------------------------------------------------------\033[0m\n");
        char tot_rx_s[32], tot_tx_s[32], tot_bw_s[32];
        format_bytes(total_rx_rate, true, tot_rx_s, sizeof(tot_rx_s));
        format_bytes(total_tx_rate, true, tot_tx_s, sizeof(tot_tx_s));
        format_bytes(total_rx_rate + total_tx_rate, true, tot_bw_s, sizeof(tot_bw_s));

        printf(" Total Bandwidth: %s (RX: %s | TX: %s)\n", tot_bw_s, tot_rx_s, tot_tx_s);
        printf("\033[1;36m--------------------------------------------------------------------------------------\033[0m\n");

        if (alert_triggered) {
            printf(" \033[41m\033[1;37m [ALERT ACTIVE] \033[0m %s (Logged to %s)\n", alert_msg, ALERT_LOG_FILE);
        } else {
            char t_str[32];
            format_bytes((double)threshold_bytes_sec, true, t_str, sizeof(t_str));
            printf(" \033[1;32m✓ All interfaces within threshold\033[0m (Limit: %s)\n", t_str);
        }
        printf("\033[1;36m======================================================================================\033[0m\n");
        fflush(stdout);

        memcpy(prev_stats, curr_stats, sizeof(curr_stats));
        prev_count = curr_count;

        iteration++;
        if (max_count > 0 && iteration >= max_count) break;

        sleep_sec(interval_sec);
    }

    printf("\nExiting netmon. Goodbye!\n");
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
