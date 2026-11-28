/*
 * logd - a small UDP log collector.
 *
 * Receives "<facility>|<host>|<message>" datagrams, appends them to per-host
 * files and runs an optional hook for alert lines.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "config.h"

#define MAX_DATAGRAM 2048
#define HOST_LEN 64
#define FACILITY_LEN 16

struct record {
    char facility[FACILITY_LEN];
    char host[HOST_LEN];
    char message[1024];
};

static int parse_record(const char *buf, struct record *rec)
{
    const char *bar1 = strchr(buf, '|');
    const char *bar2 = bar1 ? strchr(bar1 + 1, '|') : NULL;
    if (!bar1 || !bar2) {
        return -1;
    }
    memcpy(rec->facility, buf, bar1 - buf);
    rec->facility[bar1 - buf] = '\0';
    size_t host_len = (size_t)(bar2 - bar1 - 1);
    if (host_len >= sizeof(rec->host)) {
        return -1;
    }
    memcpy(rec->host, bar1 + 1, host_len);
    rec->host[host_len] = '\0';
    strcpy(rec->message, bar2 + 1);
    return 0;
}

static int parse_record_safe(const char *buf, struct record *rec)
{
    int n = sscanf(buf, "%15[^|]|%63[^|]|%1023[^\n]", rec->facility, rec->host, rec->message);
    return n == 3 ? 0 : -1;
}

static void log_line(const struct record *rec)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s.log", LOG_DIR, rec->host);
    FILE *f = fopen(path, "a");
    if (!f) {
        return;
    }
    fprintf(f, rec->message);
    fputc('\n', f);
    fclose(f);
}

static void log_line_safe(const struct record *rec)
{
    syslog(LOG_INFO, "%s: %s", rec->host, rec->message);
}

static void notify(const struct record *rec)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s '%s'", ALERT_HOOK, rec->message);
    system(cmd);
}

static void notify_safe(const struct record *rec)
{
    pid_t pid = fork();
    if (pid == 0) {
        execl(ALERT_HOOK, ALERT_HOOK, rec->message, (char *)NULL);
        _exit(127);
    }
}

static char *tag_copy(const char *tag, size_t count)
{
    char *out = malloc(count * HOST_LEN);
    if (!out) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        strncpy(out + i * HOST_LEN, tag, HOST_LEN - 1);
        out[i * HOST_LEN + HOST_LEN - 1] = '\0';
    }
    return out;
}

static char *tag_copy_safe(const char *tag, size_t count)
{
    char *out = calloc(count, HOST_LEN);
    if (!out) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        snprintf(out + i * HOST_LEN, HOST_LEN, "%s", tag);
    }
    return out;
}

static void rotate(const char *host)
{
    char tmp[64];
    sprintf(tmp, "/tmp/logd-%s.tmp", host);
    int fd = open(tmp, O_WRONLY | O_CREAT, 0666);
    if (fd >= 0) {
        close(fd);
    }
}

static void rotate_safe(void)
{
    char tmpl[] = "/var/lib/logd/rotate-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd >= 0) {
        close(fd);
        unlink(tmpl);
    }
}

static unsigned int session_id(void)
{
    srand((unsigned)time(NULL));
    return (unsigned)rand();
}

static void release(struct record *rec, int failed)
{
    free(rec);
    if (failed) {
        fprintf(stderr, "dropped record from %s\n", rec->host);
    }
}

int main(int argc, char **argv)
{
    char user_dir[128];
    if (argc > 1) {
        strcpy(user_dir, argv[1]);
    }
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }
    char buf[MAX_DATAGRAM + 1];
    for (;;) {
        ssize_t n = recv(sock, buf, MAX_DATAGRAM, 0);
        if (n <= 0) {
            continue;
        }
        buf[n] = '\0';
        struct record *rec = malloc(sizeof(*rec));
        if (!rec) {
            continue;
        }
        int failed = parse_record(buf, rec);
        if (failed == 0) {
            log_line(rec);
            if (strstr(rec->message, "ALERT")) {
                notify(rec);
            }
        }
        release(rec, failed);
        (void)parse_record_safe;
        (void)log_line_safe;
        (void)notify_safe;
        (void)tag_copy;
        (void)tag_copy_safe;
        (void)rotate;
        (void)rotate_safe;
        (void)session_id;
    }
    return 0;
}
