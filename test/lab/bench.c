/* Prints the median ns of each operation over 7 runs. A rate and seconds makes that many
 * audited connects a second, and a file name logs each CPU's clock speed until killed. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RUNS 7

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void w_getppid(long n) {
    for (long i = 0; i < n; i++) syscall(SYS_getppid);
}

static void w_open(long n) {
    for (long i = 0; i < n; i++) {
        int fd = open("/etc/hostname", O_RDONLY);
        if (fd >= 0) close(fd);
    }
}

static void w_stat(long n) {
    struct stat st;
    for (long i = 0; i < n; i++) stat("/usr/bin/true", &st);
}

static void w_write(long n) {
    char path[] = "/tmp/auditbench.XXXXXX";
    int fd = mkstemp(path);
    char buf[64] = {0};
    for (long i = 0; i < n; i++) {
        if (pwrite(fd, buf, sizeof buf, 0) < 0) break;
    }
    close(fd);
    unlink(path);
}

static void w_exec(long n) {
    for (long i = 0; i < n; i++) {
        pid_t p = fork();
        if (p == 0) {
            execl("/usr/bin/true", "true", (char *)NULL);
            _exit(127);
        }
        waitpid(p, NULL, 0);
    }
}

static void w_connect(long n) {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    bind(ls, (struct sockaddr *)&a, sizeof a);
    listen(ls, 4096);
    getsockname(ls, (struct sockaddr *)&a, &al);
    for (long i = 0; i < n; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        /* Without this a failed one leaves accept waiting for ever. */
        if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
            perror("connect");
            exit(1);
        }
        int c = accept(ls, NULL, NULL);
        close(s);
        if (c >= 0) close(c);
    }
    close(ls);
}

/* A UDP connect sends nothing, so the audit record is nearly its whole cost. */
static long flood(double rate, double seconds) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    double start = now_ns(), used = 0;
    long sent = 0;
    if (s < 0) exit(1);
    while (used < seconds) {
        for (long due = (long)(used * rate); sent < due; sent++)
            connect(s, (struct sockaddr *)&a, sizeof a);
        usleep(1000);
        used = (now_ns() - start) / 1e9;
    }
    close(s);
    return sent;
}

/* Each multiply waits for the last, so their time gives the clock, at three cycles each. */
static double multiply_ns(long n) {
    unsigned long x = 3;
    double start = now_ns();
    for (long i = 0; i < n; i++) {
        x *= 0x9E3779B97F4A7C15UL;
        __asm__ volatile("" : "+r"(x));
    }
    return now_ns() - start;
}

#define MULTIPLIES 2000
#define MULTIPLY_CYCLES 3
#define CLOCK_CPUS 64

/* The file holds a sum of GHz and a count of samples for each CPU. */
static int watch_clock(const char *path) {
    size_t size = CLOCK_CPUS * 2 * sizeof(double);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, (off_t)size) < 0) return 1;
    double *cells = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (cells == MAP_FAILED) return 1;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (long cpu = 0; cpu < cpus && cpu < CLOCK_CPUS; cpu++) {
        pid_t child = fork();
        if (child < 0) return 1;
        if (child) continue;
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof set, &set) < 0) return 1;
        sched_setscheduler(0, SCHED_FIFO, &(struct sched_param){.sched_priority = 1});
        for (;;) {
            /* The quickest of three, as an interrupt makes a run longer. */
            double best = multiply_ns(MULTIPLIES);
            for (int i = 0; i < 2; i++) {
                double again = multiply_ns(MULTIPLIES);
                if (again < best) best = again;
            }
            cells[cpu * 2] += MULTIPLIES * MULTIPLY_CYCLES / best;
            cells[cpu * 2 + 1] += 1;
            usleep(10000);
        }
    }
    while (wait(NULL) > 0) {}
    return 0;
}

struct workload {
    const char *name;
    void (*fn)(long);
    long n;
};

int main(int argc, char **argv) {
    if (argc == 2) return watch_clock(argv[1]);
    if (argc == 3) {
        printf("%ld\n", flood(atof(argv[1]), atof(argv[2])));
        return 0;
    }
    struct workload w[] = {
        {"getppid", w_getppid, 500000},
        {"pwrite", w_write, 300000},
        {"open_close", w_open, 100000},
        {"stat", w_stat, 100000},
        {"connect", w_connect, 3000},
        {"fork_exec", w_exec, 300},
    };
    for (size_t k = 0; k < sizeof w / sizeof w[0]; k++) {
        double r[RUNS];
        w[k].fn(w[k].n / 10);
        for (int i = 0; i < RUNS; i++) {
            double t0 = now_ns();
            w[k].fn(w[k].n);
            r[i] = (now_ns() - t0) / (double)w[k].n;
        }
        qsort(r, RUNS, sizeof r[0], cmp);
        printf("%s %.1f\n", w[k].name, r[RUNS / 2]);
    }
    return 0;
}
