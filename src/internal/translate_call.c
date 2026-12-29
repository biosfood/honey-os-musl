//
// Created by lukas on 9/22/25.
//
#include "sys/wait.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define MAX_TRACKED_FDS 512

static int fd_modes[MAX_TRACKED_FDS];
static off_t fd_offsets[MAX_TRACKED_FDS];
static int fd_modes_initialized = 0;
static int dup_tmp_fds[MAX_TRACKED_FDS];

static void init_fd_modes(void) {
        if (!fd_modes_initialized) {
                fd_modes[0] = O_RDONLY;
                fd_modes[1] = O_WRONLY;
                fd_modes[2] = O_WRONLY;
                fd_offsets[0] = 0;
                fd_offsets[1] = 0;
                fd_offsets[2] = 0;
                for (int i = 3; i < MAX_TRACKED_FDS; i++) {
                        fd_modes[i] = -1;
                        fd_offsets[i] = 0;
                }
                fd_modes_initialized = 1;
        }
}

static void set_fd_mode(int fd, int mode) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                fd_modes[fd] = mode & 3;
        }
}

static int get_fd_mode(int fd) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS && fd_modes[fd] != -1) {
                return fd_modes[fd];
        }
        return O_RDWR;
}

static void clear_fd_mode(int fd) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                fd_modes[fd] = -1;
        }
}

static void set_fd_offset(int fd, off_t offset) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                fd_offsets[fd] = offset;
        }
}

static off_t get_fd_offset(int fd) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                return fd_offsets[fd];
        }
        return 0;
}

static void clear_fd_offset(int fd) {
        init_fd_modes();
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                fd_offsets[fd] = 0;
        }
}

struct statx {
        uint32_t stx_mask;
        uint32_t stx_blksize;
        uint64_t stx_attributes;
        uint32_t stx_nlink;
        uint32_t stx_uid;
        uint32_t stx_gid;
        uint16_t stx_mode;
        uint16_t pad1;
        uint64_t stx_ino;
        uint64_t stx_size;
        uint64_t stx_blocks;
        uint64_t stx_attributes_mask;
        struct {
                int64_t tv_sec;
                uint32_t tv_nsec;
                int32_t pad;
        } stx_atime, stx_btime, stx_ctime, stx_mtime;
        uint32_t stx_rdev_major;
        uint32_t stx_rdev_minor;
        uint32_t stx_dev_major;
        uint32_t stx_dev_minor;
        uint64_t spare[14];
};

typedef enum {
        HONEY_SYS_RUN = 0,
        HONEY_SYS_FORK = 23,
        HONEY_SYS_YIELD = 24,
        HONEY_SYS_PTHREAD_CREATE = 25,
        HONEY_SYS_OPEN = 26,
        HONEY_SYS_READ = 27,
        HONEY_SYS_WRITE = 28,
        HONEY_SYS_FILE_CREATE = 29,
        HONEY_SYS_MMAP = 30,
        HONEY_SYS_MUNMAP = 31,
        HONEY_SYS_CLOSE = 32,
        HONEY_SYS_STAT = 33,
        HONEY_SYS_EXEC = 34,
        HONEY_SYS_SET_GP = 35,
} SyscallIds;

// same as in kernel
enum FileType {
        FILE_TYPE_DIRECTORY = 0,
        FILE_TYPE_SYMLINK = 1,
        FILE_TYPE_FILE = 2,
        FILE_TYPE_FIFO = 3,
        FILE_TYPE_SOCKET = 4,
        FILE_TYPE_LINK = 5,
};

#define PTR(x) ((void *)(uintptr_t)(x))
#define U32(x) ((uint32_t)(uintptr_t)(x))

int _open_(const char *path, const int oflag, ...);
extern uint32_t syscall_impl(uint32_t function, uint32_t parameter0,
                             uint32_t parameter1, uint32_t parameter2,
                             uint32_t parameter3);

int _close_(int fildes) {
        clear_fd_mode(fildes);
        clear_fd_offset(fildes);
        return (int)syscall_impl(HONEY_SYS_CLOSE, fildes, 0, 0, 0);
}

uint32_t get_last_slash_position(char *string) {
        uint32_t result = strlen(string);
        if (!result) {
                return 0;
        }
        result--;
        while (result && string[result] != '/') {
                result--;
        }
        return result;
}

int _create_(const char *_path, int type) {
        if (!_path || !_path[0]) {
                return -ENOENT;
        }
        char path[256];
        size_t len = strlen(_path);
        if (len >= sizeof(path)) {
                return -ENAMETOOLONG;
        }
        memcpy(path, _path, len + 1);
        while (len > 1 && path[len - 1] == '/') {
                path[--len] = '\0';
        }
        if (len == 1 && path[0] == '/') {
                return -EEXIST;
        }

        uint32_t last_slash_position = get_last_slash_position(path);
        if (last_slash_position == 0 && path[0] == '/') {
                int fd = _open_("/", O_SEARCH);
                if (fd < 0) {
                        return fd;
                }
                int result = (int)syscall_impl(HONEY_SYS_FILE_CREATE, fd,
                                               U32(path + 1), type, 0);
                _close_(fd);
                return result;
        }
        if (last_slash_position == 0) {
                return -ENOENT;
        }
        path[last_slash_position] = 0;
        int fd = _open_(path, O_SEARCH);
        path[last_slash_position] = '/';
        if (fd < 0) {
                return fd;
        }
        int result =
            (int)syscall_impl(HONEY_SYS_FILE_CREATE, fd,
                              U32(path + last_slash_position + 1), type, 0);
        _close_(fd);
        return result;
}

int _mkfifo_(const char *path, mode_t mode) {
        return _create_(path, FILE_TYPE_FIFO);
}

int _mkdir_(const char *path, mode_t mode) {
        return _create_(path, FILE_TYPE_DIRECTORY);
}

int _fstat_(int fildes, struct stat *buf) {
        return (int)syscall_impl(HONEY_SYS_STAT, fildes, U32(buf), 0, 0);
}

int _stat_(const char *restrict path, struct stat *restrict buf) {
        int open_result = _open_(path, O_RDONLY);
        if (open_result < 0) {
                return open_result;
        }
        int result = _fstat_(open_result, buf);
        _close_(open_result);
        return result;
}

int _statx_(int dirfd, const char *path, int flags, struct statx *restrict buf) {
        struct stat stat;
        memset(&stat, 0, sizeof(struct stat));
        int result;
        if (path && path[0] != '\0') {
                int open_flags = O_RDONLY;
                if (flags & AT_SYMLINK_NOFOLLOW) {
                        open_flags |= O_SYMLINK;
                }
                int fd = _open_(path, open_flags);
                if (fd < 0) {
                        return fd;
                }
                result = _fstat_(fd, &stat);
                _close_(fd);
        } else {
                result = _fstat_(dirfd, &stat);
        }
        if (result < 0) {
                return result;
        }
        if (buf) {
                memset(buf, 0, sizeof(struct statx));
                buf->stx_size = stat.st_size;
                buf->stx_blksize = stat.st_blksize ? stat.st_blksize : 4096;
                buf->stx_blocks = stat.st_blocks;
                buf->stx_mode = stat.st_mode;
                buf->stx_ino = stat.st_ino;
                buf->stx_nlink = stat.st_nlink ? stat.st_nlink : 1;
                buf->stx_rdev_major = major(stat.st_rdev);
                buf->stx_rdev_minor = minor(stat.st_rdev);
                buf->stx_mask = 0x000007ff;
        }
        return result;
}

ssize_t _read_(const int filedes, void *buffer, size_t nbyte) {
        off_t current_off = get_fd_offset(filedes);
        ssize_t ret = (int)syscall_impl(HONEY_SYS_READ, filedes, U32(buffer), nbyte,
                                         (uint32_t)current_off);
        if (ret > 0) {
                set_fd_offset(filedes, current_off + ret);
        }
        return ret;
}

ssize_t _pread_(const int filedes, void *buffer, size_t nbyte, off_t offset) {
        return (int)syscall_impl(HONEY_SYS_READ, filedes, U32(buffer), nbyte,
                                 (uint32_t)offset);
}

ssize_t _write_(const int filedes, void *buffer, size_t nbyte) {
        off_t current_off = get_fd_offset(filedes);
        ssize_t ret = (int)syscall_impl(HONEY_SYS_WRITE, filedes, U32(buffer), nbyte,
                                         (uint32_t)current_off);
        if (ret > 0) {
                set_fd_offset(filedes, current_off + ret);
        }
        return ret;
}

ssize_t _pwrite_(const int filedes, void *buffer, size_t nbyte, off_t offset) {
        return (int)syscall_impl(HONEY_SYS_WRITE, filedes, U32(buffer), nbyte,
                                 (uint32_t)offset);
}

off_t _lseek_(int filedes, off_t offset, int whence) {
        if (filedes < 0 || filedes >= MAX_TRACKED_FDS) {
                return -EBADF;
        }
        off_t new_offset = 0;
        if (whence == SEEK_SET) {
                new_offset = offset;
        } else if (whence == SEEK_CUR) {
                new_offset = get_fd_offset(filedes) + offset;
        } else if (whence == SEEK_END) {
                struct stat st;
                memset(&st, 0, sizeof(st));
                int res = _fstat_(filedes, &st);
                if (res < 0) {
                        return -EBADF;
                }
                new_offset = st.st_size + offset;
        } else {
                return -EINVAL;
        }
        if (new_offset < 0) {
                return -EINVAL;
        }
        set_fd_offset(filedes, new_offset);
        return new_offset;
}

int _symlink_(const char *target, const char *linkpath) {
        int res = _create_(linkpath, FILE_TYPE_SYMLINK);
        if (res < 0) {
                return res;
        }
        int fd = _open_(linkpath, O_WRONLY | O_SYMLINK);
        if (fd < 0) {
                return fd;
        }
        _write_(fd, (void *)target, strlen(target));
        _close_(fd);
        return 0;
}

pid_t _fork_() { return (int)syscall_impl(HONEY_SYS_FORK, 0, 0, 0, 0); }

int _open_(const char *path, const int oflag, ...) {
        int retval = (int)syscall_impl(HONEY_SYS_OPEN, U32(path), oflag, 0, 0);
        if (retval >= 0) {
                if ((oflag & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
                        _close_(retval);
                        return -EEXIST;
                }
                set_fd_mode(retval, oflag);
                if (oflag & O_APPEND) {
                        struct stat st;
                        memset(&st, 0, sizeof(st));
                        if (_fstat_(retval, &st) == 0) {
                                set_fd_offset(retval, st.st_size);
                        } else {
                                set_fd_offset(retval, 0);
                        }
                } else {
                        set_fd_offset(retval, 0);
                }
                return retval;
        }
        if (!(oflag & O_CREAT) || retval != -ENOENT) {
                return retval;
        }
        retval = _create_(path, FILE_TYPE_FILE);
        if (retval < 0) {
                return retval;
        }
        retval = (int)syscall_impl(HONEY_SYS_OPEN, U32(path), oflag, 0, 0);
        if (retval >= 0) {
                set_fd_mode(retval, oflag);
                if (oflag & O_APPEND) {
                        struct stat st;
                        memset(&st, 0, sizeof(st));
                        if (_fstat_(retval, &st) == 0) {
                                set_fd_offset(retval, st.st_size);
                        } else {
                                set_fd_offset(retval, 0);
                        }
                } else {
                        set_fd_offset(retval, 0);
                }
        }
        return retval;
}

int _execve_(const char *path, char *const argv[], char *const env[]) {
        int fd = _open_(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
                return fd;
        }
        int ret = (int)syscall_impl(HONEY_SYS_EXEC, fd, (uint32_t)argv, (uint32_t)env, 0);
        if (ret < 0) {
                _close_(fd);
        }
        return ret;
}

int _execv_(const char *path, char *const argv[]) {
        extern char **__environ;
        return _execve_(path, argv, __environ);
}

int _writev_(int fildes, const struct iovec *iov, int iovcnt) {
        int total = 0;
        for (uint32_t i = 0; i < iovcnt; i++) {
                total += _write_(fildes, iov[i].iov_base, iov[i].iov_len);
        }
        return total;
}

int honeyos_pthread_create(void *stack, void *tls) {
        return (int)syscall_impl(HONEY_SYS_PTHREAD_CREATE, U32(stack), U32(tls),
                                 0, 0);
}

typedef struct {
        void *addr;
        size_t len;
        int prot;
        int flags;
        int filedes;
        off_t off;
} __attribute__((packed)) MmapArgs;

void *_mmap_(void *addr, const size_t len, const int prot, const int flags,
             const int fildes, const off_t off) {
        if (!len) {
                return NULL;
        }
        MmapArgs args = {addr, len, prot, flags, fildes, off};
        return PTR(syscall_impl(HONEY_SYS_MMAP, U32(&args), 0, 0, 0));
}

int _munmap_(void *addr, size_t len) {
        return (int)syscall_impl(HONEY_SYS_MUNMAP, U32(addr), len, 0, 0);
}

int _waitid_(idtype_t t, pid_t pid, siginfo_t *info, int options, void *kru) {
        if (t == P_PGID) {
                info->si_pid = pid;
                info->si_code = CLD_DUMPED;
                char filename[100];
                snprintf(filename, sizeof(filename) - 1, "/proc/%i/status",
                         pid);
                int fd = _open_(filename, O_RDONLY);
                _read_(fd, &info->si_status, 4);
                _close_(fd);
        }
        return 0;
}

int _wait4_(pid_t pid, int *status, int options, struct rusage *ru) {
        (void)options;
        (void)ru;
        if (pid <= 0) {
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return -ECHILD;
        }
        char filename[100];
        snprintf(filename, sizeof(filename) - 1, "/proc/%i/status", pid);
        int fd = _open_(filename, O_RDONLY);
        if (fd < 0) {
                return -ECHILD;
        }
        int raw_code = 0;
        ssize_t n = _read_(fd, &raw_code, 4);
        _close_(fd);
        if (n < 4) {
                return -ECHILD;
        }
        if (status) {
                *status = (raw_code & 0xFF) << 8;
        }
        return pid;
}

void _exit_(int status) {
        int fd = _open_("/proc/self/status", O_WRONLY);
        _write_(fd, &status, 4);
        _close_(fd);
}

void _thread_exit_(void *result) {
        int fd = _open_("/proc/self/threads/self/status", O_WRONLY);
        if (fd >= 0) {
                _write_(fd, &result, 4);
                _close_(fd);
        }
        _exit_(-1);
}

uintptr_t tp;

extern int _end; 

long _brk_(long addr) {
        static long current_brk = 0;
        
        if (current_brk == 0) {
                // Initialize the break to the page boundary immediately after your program
                current_brk = (((long)&_end) + 0xFFF) & ~0xFFF;
        }

        // If musl is just asking for the current break (addr == 0), return it.
        if (addr == 0) {
                return current_brk;
        }

        // If musl asks to GROW the heap, we just return the current, unchanged break.
        // In Linux semantics, returning the old break means "Out of Memory / Allocation Failed".
        // This will instantly trick musl into routing all malloc() calls to your _mmap_ shim!
        return current_brk;
}

static int _pipe_flags_(int fd[2], int open_flags) {
        if (!fd) {
                return -EFAULT;
        }
        int rfd = _open_("/kernel/pipe", O_RDONLY | open_flags);
        if (rfd < 0) {
                return -EMFILE;
        }
        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", rfd);
        int wfd = _open_(path, O_WRONLY | open_flags);
        if (wfd < 0) {
                _close_(rfd);
                return -EMFILE;
        }
        fd[0] = rfd;
        fd[1] = wfd;
        set_fd_mode(rfd, O_RDONLY);
        set_fd_mode(wfd, O_WRONLY);
        set_fd_offset(rfd, 0);
        set_fd_offset(wfd, 0);
        return 0;
}

int _pipe_(int fd[2]) {
        return _pipe_flags_(fd, 0);
}

int _pipe2_(int fd[2], int flags) {
        if (flags & ~(O_CLOEXEC | O_NONBLOCK)) {
                return -EINVAL;
        }
        return _pipe_flags_(fd, flags & (O_CLOEXEC | O_NONBLOCK));
}

static int _dup_min_(int oldfd, int minfd, int cloexec) {
        if (oldfd < 0 || oldfd >= MAX_TRACKED_FDS) {
                return -EBADF;
        }
        if (minfd < 0 || minfd >= MAX_TRACKED_FDS) {
                return -EINVAL;
        }
        int mode = get_fd_mode(oldfd);
        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", oldfd);

        int tmp_count = 0;
        int result_fd = -1;
        while (1) {
                int next_fd = _open_(path, mode | cloexec);
                if (next_fd < 0) {
                        break;
                }
                if (next_fd >= minfd) {
                        result_fd = next_fd;
                        break;
                }
                if (tmp_count < MAX_TRACKED_FDS) {
                        dup_tmp_fds[tmp_count++] = next_fd;
                } else {
                        _close_(next_fd);
                        break;
                }
        }
        for (int i = 0; i < tmp_count; i++) {
                _close_(dup_tmp_fds[i]);
        }
        if (result_fd >= 0) {
                set_fd_mode(result_fd, mode);
                set_fd_offset(result_fd, get_fd_offset(oldfd));
                return result_fd;
        }
        return -EBADF;
}

int _dup_(int oldfd) {
        if (oldfd < 0 || oldfd >= MAX_TRACKED_FDS) {
                return -EBADF;
        }
        int mode = get_fd_mode(oldfd);
        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", oldfd);
        int newfd = _open_(path, mode);
        if (newfd < 0) {
                return -EBADF;
        }
        set_fd_mode(newfd, mode);
        set_fd_offset(newfd, get_fd_offset(oldfd));
        return newfd;
}

static int _dup2_flags_(int oldfd, int newfd, int cloexec) {
        if (oldfd < 0 || newfd < 0 || oldfd >= MAX_TRACKED_FDS || newfd >= MAX_TRACKED_FDS) {
                return -EBADF;
        }

        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", oldfd);

        if (oldfd == newfd) {
                int probe = _open_(path, O_RDONLY | O_CLOEXEC);
                if (probe < 0) {
                        return -EBADF;
                }
                _close_(probe);
                return newfd;
        }

        int mode = get_fd_mode(oldfd);

        int probe = _open_(path, mode | cloexec);
        if (probe < 0) {
                return -EBADF;
        }

        if (probe == newfd) {
                set_fd_mode(newfd, mode);
                set_fd_offset(newfd, get_fd_offset(oldfd));
                return newfd;
        }

        _close_(probe);
        _close_(newfd);

        int tmp_count = 0;
        int target_fd = -1;

        while (1) {
                int next_fd = _open_(path, mode | cloexec);
                if (next_fd < 0) {
                        break;
                }
                if (next_fd == newfd) {
                        target_fd = next_fd;
                        break;
                }
                if (next_fd > newfd) {
                        _close_(next_fd);
                        break;
                }
                if (tmp_count < MAX_TRACKED_FDS) {
                        dup_tmp_fds[tmp_count++] = next_fd;
                } else {
                        _close_(next_fd);
                        break;
                }
        }

        for (int i = 0; i < tmp_count; i++) {
                _close_(dup_tmp_fds[i]);
        }

        if (target_fd == newfd) {
                set_fd_mode(newfd, mode);
                set_fd_offset(newfd, get_fd_offset(oldfd));
                return newfd;
        }
        return -EMFILE;
}

int _dup2_(int oldfd, int newfd) {
        return _dup2_flags_(oldfd, newfd, 0);
}

int _dup3_(int oldfd, int newfd, int flags) {
        if (oldfd == newfd) {
                return -EINVAL;
        }
        if (flags & ~O_CLOEXEC) {
                return -EINVAL;
        }
        return _dup2_flags_(oldfd, newfd, (flags & O_CLOEXEC) ? O_CLOEXEC : 0);
}

static int _fdinfo_read_(int fd, uint32_t *out_flags) {
        char path[40];
        snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
        int info_fd = _open_(path, O_RDONLY | O_CLOEXEC);
        if (info_fd < 0) {
                return -EBADF;
        }
        uint32_t flags = 0;
        ssize_t n = _read_(info_fd, &flags, sizeof(flags));
        _close_(info_fd);
        if (n < (ssize_t)sizeof(flags)) {
                return -EBADF;
        }
        *out_flags = flags;
        return 0;
}

static int _fdinfo_write_(int fd, uint32_t flags) {
        char path[40];
        snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
        int info_fd = _open_(path, O_WRONLY | O_CLOEXEC);
        if (info_fd < 0) {
                return -EBADF;
        }
        ssize_t n = _write_(info_fd, &flags, sizeof(flags));
        _close_(info_fd);
        if (n < (ssize_t)sizeof(flags)) {
                return -EBADF;
        }
        return 0;
}

static int _fcntl_(int fd, int cmd, long arg) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS) {
                return -EBADF;
        }
        switch (cmd) {
        case F_GETFD: {
                uint32_t flags = 0;
                int rc = _fdinfo_read_(fd, &flags);
                if (rc < 0) {
                        return rc;
                }
                return (int)(flags & FD_CLOEXEC);
        }
        case F_SETFD: {
                uint32_t flags = 0;
                int rc = _fdinfo_read_(fd, &flags);
                if (rc < 0) {
                        return rc;
                }
                flags = (flags & ~((uint32_t)FD_CLOEXEC)) |
                        ((arg & FD_CLOEXEC) ? FD_CLOEXEC : 0);
                return _fdinfo_write_(fd, flags);
        }
        case F_DUPFD:
                return _dup_min_(fd, (int)arg, 0);
        case F_DUPFD_CLOEXEC:
                return _dup_min_(fd, (int)arg, O_CLOEXEC);
        case F_GETFL: {
                uint32_t flags = 0;
                int rc = _fdinfo_read_(fd, &flags);
                if (rc < 0) {
                        return rc;
                }
                return get_fd_mode(fd) | (int)(flags & O_NONBLOCK);
        }
        case F_SETFL: {
                uint32_t flags = 0;
                int rc = _fdinfo_read_(fd, &flags);
                if (rc < 0) {
                        return rc;
                }
                flags = (flags & ~((uint32_t)O_NONBLOCK)) |
                        ((arg & O_NONBLOCK) ? O_NONBLOCK : 0);
                return _fdinfo_write_(fd, flags);
        }
        default:
                return -EINVAL;
        }
}

static uint32_t rng_state = 0x853c49e7;

static uint32_t get_random_u32(void) {
        uint32_t tsc = 0;
        __asm__ volatile("rdtsc" : "=a"(tsc) : : "edx");
        rng_state ^= tsc;
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 17;
        rng_state ^= rng_state << 5;
        return rng_state;
}

static ssize_t _getrandom_(void *buf, size_t buflen, unsigned int flags) {
        (void)flags;
        uint8_t *b = (uint8_t *)buf;
        for (size_t i = 0; i < buflen; i++) {
                b[i] = (uint8_t)(get_random_u32() & 0xFF);
        }
        return (ssize_t)buflen;
}

// --- Clock & Sleep (/dev/clock) ---

static int _read_clock_ns_(clockid_t clk, uint64_t *out_ns) {
        const char *path = "/dev/clock/monotonic";
        if (clk == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_COARSE
            || clk == CLOCK_REALTIME_COARSE
#endif
        ) {
                path = "/dev/clock/realtime";
        }
        int fd = _open_(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
                *out_ns = 0;
                return 0;
        }
        uint64_t ns = 0;
        ssize_t n = _read_(fd, &ns, sizeof(ns));
        _close_(fd);
        if (n < (ssize_t)sizeof(ns)) {
                *out_ns = 0;
                return 0;
        }
        *out_ns = ns;
        return 0;
}

static int _clock_gettime64_(clockid_t clk, struct timespec *ts) {
        if (!ts) {
                return -EFAULT;
        }
        uint64_t ns = 0;
        _read_clock_ns_(clk, &ns);
        ts->tv_sec = (time_t)(ns / 1000000000ULL);
        ts->tv_nsec = (long)(ns % 1000000000ULL);
        return 0;
}

static int _clock_gettime32_(clockid_t clk, long ts32[2]) {
        if (!ts32) {
                return -EFAULT;
        }
        uint64_t ns = 0;
        _read_clock_ns_(clk, &ns);
        ts32[0] = (long)(ns / 1000000000ULL);
        ts32[1] = (long)(ns % 1000000000ULL);
        return 0;
}

static int _clock_settime64_(clockid_t clk, const struct timespec *ts) {
        if (!ts) {
                return -EFAULT;
        }
        if (clk != CLOCK_REALTIME) {
                return -EINVAL;
        }
        int fd = _open_("/dev/clock/realtime", O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
                return fd;
        }
        uint64_t ns = (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
        ssize_t n = _write_(fd, &ns, sizeof(ns));
        _close_(fd);
        return n == (ssize_t)sizeof(ns) ? 0 : -EIO;
}

static int _gettimeofday32_(long tv32[2]) {
        if (!tv32) {
                return -EFAULT;
        }
        uint64_t ns = 0;
        _read_clock_ns_(CLOCK_REALTIME, &ns);
        tv32[0] = (long)(ns / 1000000000ULL);
        tv32[1] = (long)((ns % 1000000000ULL) / 1000ULL);
        return 0;
}

static int _sleep_ms_(uint64_t ms) {
        if (ms == 0) {
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
        }
        char path[48];
        snprintf(path, sizeof(path), "/dev/clock/sleep/%llu",
                 (unsigned long long)ms);
        int fd = _open_(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
        }
        uint64_t done = 0;
        _read_(fd, &done, sizeof(done));
        _close_(fd);
        return 0;
}

static int _clock_nanosleep_ns_(clockid_t clk, int flags, int64_t sec,
                                int64_t nsec) {
        if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) {
                return -EINVAL;
        }
        uint64_t target_ns =
            (uint64_t)sec * 1000000000ULL + (uint64_t)nsec;
        uint64_t wait_ns = target_ns;
        if (flags & TIMER_ABSTIME) {
                uint64_t now_ns = 0;
                _read_clock_ns_(clk, &now_ns);
                if (target_ns <= now_ns) {
                        return 0;
                }
                wait_ns = target_ns - now_ns;
        }
        if (wait_ns == 0) {
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
        }
        uint64_t ms = (wait_ns + 999999ULL) / 1000000ULL;
        return _sleep_ms_(ms);
}

// --- I/O Multiplexing (/kernel/poll + /dev/clock/sleep) ---

#define KERNEL_POLL_CMD_SET 1
#define KERNEL_POLL_CMD_ADD 2
#define KERNEL_POLL_CMD_MOD 3
#define KERNEL_POLL_CMD_DEL 4
#define KERNEL_POLL_FLAG_NONBLOCK 1
#define POLL_TIMER_SENTINEL UINT64_MAX

typedef struct __attribute__((packed)) {
        int32_t fd;
        uint16_t events;
        uint16_t revents;
        uint64_t user_data;
} KernelPollEntry;

typedef struct __attribute__((packed)) {
        uint32_t cmd;
        uint32_t flags;
        uint32_t count;
} KernelPollWriteHeader;

static int _kpoll_write_cmd_(int pfd, uint32_t cmd, uint32_t flags,
                             const KernelPollEntry *entries, uint32_t count) {
        size_t total = sizeof(KernelPollWriteHeader) +
                       (size_t)count * sizeof(KernelPollEntry);
        uint8_t stack_buf[sizeof(KernelPollWriteHeader) +
                          65 * sizeof(KernelPollEntry)];
        uint8_t *buf = total <= sizeof(stack_buf) ? stack_buf : malloc(total);
        if (!buf) {
                return -ENOMEM;
        }
        KernelPollWriteHeader hdr;
        hdr.cmd = cmd;
        hdr.flags = flags;
        hdr.count = count;
        memcpy(buf, &hdr, sizeof(hdr));
        if (count > 0 && entries) {
                memcpy(buf + sizeof(hdr), entries,
                       (size_t)count * sizeof(KernelPollEntry));
        }
        ssize_t w = _write_(pfd, buf, total);
        if (buf != stack_buf) {
                free(buf);
        }
        return w < 0 ? (int)w : 0;
}

static int _poll_ms_(struct pollfd *fds, nfds_t nfds, int64_t timeout_ms) {
        if (nfds > MAX_TRACKED_FDS) {
                return -EINVAL;
        }
        for (nfds_t i = 0; i < nfds; i++) {
                fds[i].revents = 0;
        }
        if (nfds == 0) {
                if (timeout_ms > 0) {
                        _sleep_ms_((uint64_t)timeout_ms);
                }
                return 0;
        }
        if (!fds) {
                return -EFAULT;
        }

        int pfd = _open_("/kernel/poll", O_RDWR | O_CLOEXEC);
        if (pfd < 0) {
                return pfd;
        }

        KernelPollEntry stack_in[65];
        KernelPollEntry stack_out[65];
        size_t max_entries = (size_t)nfds + 1;
        KernelPollEntry *in_entries =
            max_entries <= 65
                ? stack_in
                : (KernelPollEntry *)malloc(max_entries * sizeof(KernelPollEntry));
        KernelPollEntry *out_entries =
            max_entries <= 65
                ? stack_out
                : (KernelPollEntry *)malloc(max_entries * sizeof(KernelPollEntry));
        if (!in_entries || !out_entries) {
                if (in_entries && in_entries != stack_in) free(in_entries);
                if (out_entries && out_entries != stack_out) free(out_entries);
                _close_(pfd);
                return -ENOMEM;
        }

        for (nfds_t i = 0; i < nfds; i++) {
                in_entries[i].fd = fds[i].fd;
                in_entries[i].events = (uint16_t)fds[i].events;
                in_entries[i].revents = 0;
                in_entries[i].user_data = (uint64_t)i;
        }

        // Fast non-blocking check first (avoids opening /dev/clock/sleep if already ready)
        int rc = _kpoll_write_cmd_(pfd, KERNEL_POLL_CMD_SET,
                                   KERNEL_POLL_FLAG_NONBLOCK, in_entries,
                                   (uint32_t)nfds);
        if (rc < 0) {
                if (in_entries != stack_in) free(in_entries);
                if (out_entries != stack_out) free(out_entries);
                _close_(pfd);
                return rc;
        }

        ssize_t nbytes = _read_(pfd, out_entries,
                                max_entries * sizeof(KernelPollEntry));
        int ready_count = 0;
        if (nbytes > 0) {
                size_t got = (size_t)nbytes / sizeof(KernelPollEntry);
                for (size_t i = 0; i < got; i++) {
                        uint64_t idx = out_entries[i].user_data;
                        if (idx < nfds) {
                                fds[idx].revents = (short)out_entries[i].revents;
                                ready_count++;
                        }
                }
        }

        if (ready_count > 0 || timeout_ms == 0) {
                if (in_entries != stack_in) free(in_entries);
                if (out_entries != stack_out) free(out_entries);
                _close_(pfd);
                return ready_count;
        }

        // Blocking wait (optionally with /dev/clock/sleep/<timeout_ms>)
        int timer_fd = -1;
        uint32_t total_count = (uint32_t)nfds;
        if (timeout_ms > 0) {
                char tpath[48];
                snprintf(tpath, sizeof(tpath), "/dev/clock/sleep/%llu",
                         (unsigned long long)timeout_ms);
                timer_fd = _open_(tpath, O_RDONLY | O_CLOEXEC);
                if (timer_fd < 0) {
                        // Clock daemon not mounted yet; yield once and return 0
                        if (in_entries != stack_in) free(in_entries);
                        if (out_entries != stack_out) free(out_entries);
                        _close_(pfd);
                        syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                        return 0;
                }
                in_entries[total_count].fd = timer_fd;
                in_entries[total_count].events = POLLIN;
                in_entries[total_count].revents = 0;
                in_entries[total_count].user_data = POLL_TIMER_SENTINEL;
                total_count++;
        }

        rc = _kpoll_write_cmd_(pfd, KERNEL_POLL_CMD_SET, 0, in_entries,
                               total_count);
        if (rc == 0) {
                nbytes = _read_(pfd, out_entries,
                                max_entries * sizeof(KernelPollEntry));
                if (nbytes > 0) {
                        size_t got = (size_t)nbytes / sizeof(KernelPollEntry);
                        for (size_t i = 0; i < got; i++) {
                                uint64_t idx = out_entries[i].user_data;
                                if (idx != POLL_TIMER_SENTINEL && idx < nfds) {
                                        fds[idx].revents =
                                            (short)out_entries[i].revents;
                                        ready_count++;
                                }
                        }
                }
        }

        if (timer_fd >= 0) {
                _close_(timer_fd);
        }
        _close_(pfd);
        if (in_entries != stack_in) free(in_entries);
        if (out_entries != stack_out) free(out_entries);
        return rc < 0 ? rc : ready_count;
}

static int64_t _timespec_to_ms_(int64_t sec, int64_t nsec) {
        if (sec < 0 || nsec < 0) {
                return -1;
        }
        if (sec == 0 && nsec == 0) {
                return 0;
        }
        return sec * 1000LL + (nsec + 999999LL) / 1000000LL;
}

static int _select_ms_(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds,
                       int64_t timeout_ms) {
        if (nfds < 0 || nfds > FD_SETSIZE) {
                return -EINVAL;
        }
        struct pollfd pfds[MAX_TRACKED_FDS];
        nfds_t count = 0;
        int limit = nfds < MAX_TRACKED_FDS ? nfds : MAX_TRACKED_FDS;
        for (int fd = 0; fd < limit; fd++) {
                short ev = 0;
                if (rfds && FD_ISSET(fd, rfds)) ev |= POLLIN;
                if (wfds && FD_ISSET(fd, wfds)) ev |= POLLOUT;
                if (efds && FD_ISSET(fd, efds)) ev |= POLLPRI;
                if (ev) {
                        pfds[count].fd = fd;
                        pfds[count].events = ev;
                        pfds[count].revents = 0;
                        count++;
                }
        }

        int rc = _poll_ms_(pfds, count, timeout_ms);
        if (rc < 0) {
                return rc;
        }
        if (rfds) FD_ZERO(rfds);
        if (wfds) FD_ZERO(wfds);
        if (efds) FD_ZERO(efds);

        int total_bits = 0;
        for (nfds_t i = 0; i < count; i++) {
                short rev = pfds[i].revents;
                if (rev & POLLNVAL) {
                        return -EBADF;
                }
                if (rfds && (pfds[i].events & POLLIN) &&
                    (rev & (POLLIN | POLLHUP | POLLERR))) {
                        FD_SET(pfds[i].fd, rfds);
                        total_bits++;
                }
                if (wfds && (pfds[i].events & POLLOUT) &&
                    (rev & (POLLOUT | POLLERR))) {
                        FD_SET(pfds[i].fd, wfds);
                        total_bits++;
                }
                if (efds && (pfds[i].events & POLLPRI) && (rev & POLLPRI)) {
                        FD_SET(pfds[i].fd, efds);
                        total_bits++;
                }
        }
        return total_bits;
}

static int _epoll_create1_(int flags) {
        if (flags & ~EPOLL_CLOEXEC) {
                return -EINVAL;
        }
        return _open_("/kernel/poll",
                      O_RDWR | ((flags & EPOLL_CLOEXEC) ? O_CLOEXEC : 0));
}

static int _epoll_ctl_(int epfd, int op, int fd, struct epoll_event *ev) {
        uint32_t cmd = 0;
        if (op == EPOLL_CTL_ADD) {
                cmd = KERNEL_POLL_CMD_ADD;
        } else if (op == EPOLL_CTL_MOD) {
                cmd = KERNEL_POLL_CMD_MOD;
        } else if (op == EPOLL_CTL_DEL) {
                cmd = KERNEL_POLL_CMD_DEL;
        } else {
                return -EINVAL;
        }
        if (cmd != KERNEL_POLL_CMD_DEL && !ev) {
                return -EFAULT;
        }
        KernelPollEntry entry;
        entry.fd = fd;
        entry.events = ev ? (uint16_t)(ev->events & 0xFFFF) : 0;
        entry.revents = 0;
        entry.user_data = ev ? ev->data.u64 : 0;
        return _kpoll_write_cmd_(epfd, cmd, 0, &entry, 1);
}

static int _epoll_wait_ms_(int epfd, struct epoll_event *events, int maxevents,
                           int64_t timeout_ms) {
        if (maxevents <= 0) {
                return -EINVAL;
        }
        if (!events) {
                return -EFAULT;
        }
        size_t cap = (size_t)maxevents + 1;
        KernelPollEntry stack_out[65];
        KernelPollEntry *out =
            cap <= 65 ? stack_out
                      : (KernelPollEntry *)malloc(cap * sizeof(KernelPollEntry));
        if (!out) {
                return -ENOMEM;
        }

        // Fast non-blocking check when timeout_ms >= 0
        if (timeout_ms >= 0) {
                int old_fl = _fcntl_(epfd, F_GETFL, 0);
                if (old_fl < 0) {
                        if (out != stack_out) free(out);
                        return -EBADF;
                }
                if (!(old_fl & O_NONBLOCK)) {
                        _fcntl_(epfd, F_SETFL, old_fl | O_NONBLOCK);
                }
                ssize_t nbytes = _read_(epfd, out, cap * sizeof(KernelPollEntry));
                if (!(old_fl & O_NONBLOCK)) {
                        _fcntl_(epfd, F_SETFL, old_fl);
                }
                int count = 0;
                if (nbytes > 0) {
                        size_t got = (size_t)nbytes / sizeof(KernelPollEntry);
                        for (size_t i = 0; i < got && count < maxevents; i++) {
                                if (out[i].user_data != POLL_TIMER_SENTINEL) {
                                        events[count].events = out[i].revents;
                                        events[count].data.u64 = out[i].user_data;
                                        count++;
                                }
                        }
                }
                if (count > 0 || timeout_ms == 0) {
                        if (out != stack_out) free(out);
                        return count;
                }
        }

        // Blocking wait (optionally attaching /dev/clock/sleep/<timeout_ms>)
        int timer_fd = -1;
        if (timeout_ms > 0) {
                char tpath[48];
                snprintf(tpath, sizeof(tpath), "/dev/clock/sleep/%llu",
                         (unsigned long long)timeout_ms);
                timer_fd = _open_(tpath, O_RDONLY | O_CLOEXEC);
                if (timer_fd < 0) {
                        if (out != stack_out) free(out);
                        syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                        return 0;
                }
                KernelPollEntry te;
                te.fd = timer_fd;
                te.events = POLLIN;
                te.revents = 0;
                te.user_data = POLL_TIMER_SENTINEL;
                _kpoll_write_cmd_(epfd, KERNEL_POLL_CMD_ADD, 0, &te, 1);
        }

        ssize_t nbytes = _read_(epfd, out, cap * sizeof(KernelPollEntry));

        if (timer_fd >= 0) {
                KernelPollEntry te;
                te.fd = timer_fd;
                te.events = 0;
                te.revents = 0;
                te.user_data = POLL_TIMER_SENTINEL;
                _kpoll_write_cmd_(epfd, KERNEL_POLL_CMD_DEL, 0, &te, 1);
                _close_(timer_fd);
        }

        int count = 0;
        if (nbytes > 0) {
                size_t got = (size_t)nbytes / sizeof(KernelPollEntry);
                for (size_t i = 0; i < got && count < maxevents; i++) {
                        if (out[i].user_data != POLL_TIMER_SENTINEL) {
                                events[count].events = out[i].revents;
                                events[count].data.u64 = out[i].user_data;
                                count++;
                        }
                }
        }
        if (out != stack_out) free(out);
        return nbytes < 0 ? (int)nbytes : count;
}

long translate_call(long n, long a1, long a2, long a3, long a4, long a5,
                    long a6) {
        switch (n) {
#ifdef SYS_getrandom
        case SYS_getrandom:
                return _getrandom_(PTR(a1), a2, a3);
#endif
        case SYS_open:
                return _open_(PTR(a1), a2);
        case SYS_openat:
                return _open_(PTR(a2), a3);
        case SYS_write:
                return _write_(a1, PTR(a2), a3);
#ifdef SYS_pwrite64
        case SYS_pwrite64:
                return _pwrite_(a1, PTR(a2), a3, a4);
#elif defined(SYS_pwrite)
        case SYS_pwrite:
                return _pwrite_(a1, PTR(a2), a3, a4);
#endif
        case SYS_writev:
                return _writev_(a1, PTR(a2), a3);
        case SYS_read:
                return _read_(a1, PTR(a2), a3);
#ifdef SYS_pread64
        case SYS_pread64:
                return _pread_(a1, PTR(a2), a3, a4);
#elif defined(SYS_pread)
        case SYS_pread:
                return _pread_(a1, PTR(a2), a3, a4);
#endif
#ifdef SYS__llseek
        case SYS__llseek: {
                int64_t off = ((int64_t)a2 << 32) | (uint32_t)a3;
                off_t result = _lseek_(a1, (off_t)off, a5);
                if (result < 0) {
                        return result;
                }
                if (a4) {
                        *(off_t *)PTR(a4) = result;
                }
                return 0;
        }
#endif
#ifdef SYS_lseek
        case SYS_lseek:
                return _lseek_(a1, a2, a3);
#endif
#ifdef SYS_getdents
        case SYS_getdents:
                return _read_(a1, PTR(a2), a3);
#endif
#ifdef SYS_getdents64
        case SYS_getdents64:
                return _read_(a1, PTR(a2), a3);
#endif
        case SYS_execve:
                return _execve_(PTR(a1), PTR(a2), PTR(a3));
        case SYS_mmap:
                return U32(_mmap_(PTR(a1), a2, a3, a4, a5, a6));
        case SYS_mmap2:
                return U32(_mmap_(PTR(a1), a2, a3, a4, a5, a6 << 12));
        case SYS_munmap:
                return _munmap_(PTR(a1), a2);
#ifdef SYS_mremap
        case SYS_mremap:
                return -ENOSYS;
#endif
        case SYS_fork:
                return _fork_();
        case SYS_mkdir:
                return _mkdir_(PTR(a1), a2);
#ifdef SYS_mkdirat
        case SYS_mkdirat:
                return _mkdir_(PTR(a2), a3);
#endif
        case SYS_symlink:
                return _symlink_(PTR(a1), PTR(a2));
        case SYS_symlinkat:
                return _symlink_(PTR(a1), PTR(a3));
        case SYS_mknod:
                if (a2 & S_IFIFO) {
                        return _create_(PTR(a1), FILE_TYPE_FIFO);
                }
                break;
        case SYS_close:
                return _close_(a1);
        case SYS_pipe:
                return _pipe_(PTR(a1));
        case SYS_pipe2:
                return _pipe2_(PTR(a1), a2);
        case SYS_dup:
                return _dup_(a1);
        case SYS_dup2:
                return _dup2_(a1, a2);
        case SYS_dup3:
                return _dup3_(a1, a2, a3);
#ifdef SYS_fcntl
        case SYS_fcntl:
                return _fcntl_(a1, a2, a3);
#endif
#ifdef SYS_fcntl64
        case SYS_fcntl64:
                return _fcntl_(a1, a2, a3);
#endif
        case SYS_set_thread_area:
                return (long)syscall_impl(HONEY_SYS_SET_GP, a1, 0, 0, 0);
        case SYS_get_thread_area:
                __asm__("movl %%gs:0,%0" : "=r"(tp));
                return (long)tp;
        case SYS_fstat:
                return _fstat_(a1, PTR(a2));
        case SYS_statx:
                return _statx_(a1, PTR(a2), a3, PTR(a5));
        case SYS_waitid:
                return _waitid_(a1, a2, PTR(a3), a4, PTR(a5));
        case SYS_wait4:
                return _wait4_(a1, PTR(a2), a3, PTR(a4));
        case SYS_exit:
                _thread_exit_(PTR(a1));
                return 0;
        case SYS_exit_group:
                _exit_(a1);
                return 0;
        case SYS_brk:
                return _brk_(a1);
#ifdef SYS_rt_sigaction
        case SYS_rt_sigaction:
                if (a3) {
                        memset(PTR(a3), 0, a4 ? a4 : 32);
                }
                return 0;
#endif
#ifdef SYS_sigaction
        case SYS_sigaction:
                if (a3) {
                        memset(PTR(a3), 0, 32);
                }
                return 0;
#endif
#ifdef SYS_futex
        case SYS_futex:
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
#endif
#ifdef SYS_sched_yield
        case SYS_sched_yield:
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
#endif
#ifdef SYS_pause
        case SYS_pause:
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
#endif
#ifdef SYS_nanosleep
        case SYS_nanosleep: {
                const long *req32 = (const long *)PTR(a1);
                if (!req32) return -EFAULT;
                return _clock_nanosleep_ns_(CLOCK_REALTIME, 0, req32[0],
                                            req32[1]);
        }
#endif
#ifdef SYS_clock_nanosleep_time32
        case SYS_clock_nanosleep_time32: {
                const long *req32 = (const long *)PTR(a3);
                if (!req32) return -EFAULT;
                return _clock_nanosleep_ns_((clockid_t)a1, (int)a2, req32[0],
                                            req32[1]);
        }
#endif
#ifdef SYS_clock_nanosleep_time64
        case SYS_clock_nanosleep_time64: {
                const long long *req64 = (const long long *)PTR(a3);
                if (!req64) return -EFAULT;
                return _clock_nanosleep_ns_((clockid_t)a1, (int)a2, req64[0],
                                            req64[1]);
        }
#endif
#ifdef SYS_clock_gettime64
        case SYS_clock_gettime64:
                return _clock_gettime64_((clockid_t)a1, PTR(a2));
#endif
#ifdef SYS_clock_gettime32
        case SYS_clock_gettime32:
                return _clock_gettime32_((clockid_t)a1, PTR(a2));
#endif
#ifdef SYS_clock_settime64
        case SYS_clock_settime64:
                return _clock_settime64_((clockid_t)a1, PTR(a2));
#endif
#ifdef SYS_clock_getres_time64
        case SYS_clock_getres_time64: {
                struct timespec *ts = (struct timespec *)PTR(a2);
                if (ts) {
                        ts->tv_sec = 0;
                        ts->tv_nsec = 1000000;
                }
                return 0;
        }
#endif
#ifdef SYS_clock_getres_time32
        case SYS_clock_getres_time32: {
                long *ts32 = (long *)PTR(a2);
                if (ts32) {
                        ts32[0] = 0;
                        ts32[1] = 1000000;
                }
                return 0;
        }
#endif
#ifdef SYS_gettimeofday_time32
        case SYS_gettimeofday_time32:
                return _gettimeofday32_(PTR(a1));
#endif
#ifdef SYS_poll
        case SYS_poll:
                return _poll_ms_(PTR(a1), (nfds_t)a2, (int64_t)(int)a3);
#endif
#ifdef SYS_ppoll
        case SYS_ppoll: {
                const long *ts32 = (const long *)PTR(a3);
                int64_t ms = ts32 ? _timespec_to_ms_(ts32[0], ts32[1]) : -1;
                return _poll_ms_(PTR(a1), (nfds_t)a2, ms);
        }
#endif
#ifdef SYS_ppoll_time64
        case SYS_ppoll_time64: {
                const long long *ts64 = (const long long *)PTR(a3);
                int64_t ms = ts64 ? _timespec_to_ms_(ts64[0], ts64[1]) : -1;
                return _poll_ms_(PTR(a1), (nfds_t)a2, ms);
        }
#endif
#ifdef SYS__newselect
        case SYS__newselect: {
                const long *tv32 = (const long *)PTR(a5);
                int64_t ms =
                    tv32 ? _timespec_to_ms_(tv32[0], (int64_t)tv32[1] * 1000LL)
                         : -1;
                return _select_ms_((int)a1, PTR(a2), PTR(a3), PTR(a4), ms);
        }
#endif
#ifdef SYS_pselect6
        case SYS_pselect6: {
                const long *ts32 = (const long *)PTR(a5);
                int64_t ms = ts32 ? _timespec_to_ms_(ts32[0], ts32[1]) : -1;
                return _select_ms_((int)a1, PTR(a2), PTR(a3), PTR(a4), ms);
        }
#endif
#ifdef SYS_pselect6_time64
        case SYS_pselect6_time64: {
                const long long *ts64 = (const long long *)PTR(a5);
                int64_t ms = ts64 ? _timespec_to_ms_(ts64[0], ts64[1]) : -1;
                return _select_ms_((int)a1, PTR(a2), PTR(a3), PTR(a4), ms);
        }
#endif
#ifdef SYS_epoll_create
        case SYS_epoll_create:
                return a1 <= 0 ? -EINVAL : _epoll_create1_(0);
#endif
#ifdef SYS_epoll_create1
        case SYS_epoll_create1:
                return _epoll_create1_((int)a1);
#endif
#ifdef SYS_epoll_ctl
        case SYS_epoll_ctl:
                return _epoll_ctl_((int)a1, (int)a2, (int)a3, PTR(a4));
#endif
#ifdef SYS_epoll_wait
        case SYS_epoll_wait:
                return _epoll_wait_ms_((int)a1, PTR(a2), (int)a3,
                                       (int64_t)(int)a4);
#endif
#ifdef SYS_epoll_pwait
        case SYS_epoll_pwait:
                return _epoll_wait_ms_((int)a1, PTR(a2), (int)a3,
                                       (int64_t)(int)a4);
#endif
#ifdef SYS_epoll_pwait2
        case SYS_epoll_pwait2: {
                const long long *ts64 = (const long long *)PTR(a4);
                int64_t ms = ts64 ? _timespec_to_ms_(ts64[0], ts64[1]) : -1;
                return _epoll_wait_ms_((int)a1, PTR(a2), (int)a3, ms);
        }
#endif
        default:;
        }
        return 0;
}
