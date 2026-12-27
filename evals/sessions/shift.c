// Moves the wall clock that a program sees by CLOCK_SHIFT seconds (LD_PRELOAD).
// A replay under another date shows which files depend on the clock. Programs that are
// linked statically (most Go ones) keep the real time.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <semaphore.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

static long shift(void) {
  static long s;
  static int known;
  if (!known) {
    const char *e = getenv("CLOCK_SHIFT");
    s = e ? atol(e) : 0;
    known = 1;
  }
  return s;
}

static int wall(clockid_t c) { return c == CLOCK_REALTIME || c == CLOCK_REALTIME_COARSE; }

int clock_gettime(clockid_t c, struct timespec *t) {
  static int (*real)(clockid_t, struct timespec *);
  if (!real) real = dlsym(RTLD_NEXT, "clock_gettime");
  int r = real(c, t);
  if (!r && wall(c)) t->tv_sec += shift();
  return r;
}

int gettimeofday(struct timeval *t, void *z) {
  struct timespec n;
  (void)z;
  int r = clock_gettime(CLOCK_REALTIME, &n);
  if (t) t->tv_sec = n.tv_sec, t->tv_usec = n.tv_nsec / 1000;
  return r;
}

time_t time(time_t *t) {
  struct timespec n;
  clock_gettime(CLOCK_REALTIME, &n);
  if (t) *t = n.tv_sec;
  return n.tv_sec;
}

int timespec_get(struct timespec *t, int base) {
  return base == TIME_UTC && !clock_gettime(CLOCK_REALTIME, t) ? base : 0;
}

// A deadline that was made from the moved clock goes to the kernel in real time.
int sem_timedwait(sem_t *s, const struct timespec *t) {
  static int (*real)(sem_t *, const struct timespec *);
  if (!real) real = dlsym(RTLD_NEXT, "sem_timedwait");
  struct timespec n = *t;
  n.tv_sec -= shift();
  return real(s, &n);
}
