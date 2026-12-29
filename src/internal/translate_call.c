//
// Created by lukas on 9/22/25.
//
#include "sys/wait.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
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

ssize_t _getrandom_(void *buf, size_t buflen, unsigned int flags) {
        (void)flags;
        uint8_t *b = (uint8_t *)buf;
        for (size_t i = 0; i < buflen; i++) {
                b[i] = (uint8_t)(get_random_u32() & 0xFF);
        }
        return (ssize_t)buflen;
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
        case SYS_nanosleep:
                syscall_impl(HONEY_SYS_YIELD, 0, 0, 0, 0);
                return 0;
#endif
        default:;
        }
        return 0;
}
