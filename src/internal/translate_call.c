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
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAX_TRACKED_FDS 128

static int fd_modes[MAX_TRACKED_FDS];
static int fd_modes_initialized = 0;
static int dup_tmp_fds[MAX_TRACKED_FDS];

static void init_fd_modes(void) {
        if (!fd_modes_initialized) {
                fd_modes[0] = O_RDONLY;
                fd_modes[1] = O_WRONLY;
                fd_modes[2] = O_WRONLY;
                for (int i = 3; i < MAX_TRACKED_FDS; i++) {
                        fd_modes[i] = -1;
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
        char path[255];
        strcpy(path, _path);
        uint32_t last_slash_position = get_last_slash_position(path);
        if (last_slash_position == 0) {
                int fd = _open_("/", O_SEARCH);
                if (fd < 0) {
                        return -1;
                }
                int result = (int)syscall_impl(HONEY_SYS_FILE_CREATE, fd,
                                               U32(path + 1), type, 0);
                close(fd);
                return result;
        }
        path[last_slash_position] = 0;
        int fd = _open_(path, O_SEARCH);
        path[last_slash_position] = '/';
        if (fd < 0) {
                return -1;
        }
        int result =
            (int)syscall_impl(HONEY_SYS_FILE_CREATE, fd,
                              U32(path + last_slash_position + 1), type, 0);
        close(fd);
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
        int open_result = _open_(path, 0);
        if (open_result < 0) {
                return open_result;
        }
        return _fstat_(open_result, buf);
}

int _statx_(int fd, struct statx *restrict buf) {
        struct stat stat;
        int result = _fstat_(fd, &stat);
        buf->stx_size = stat.st_size;
        buf->stx_blksize = stat.st_blksize;
        buf->stx_blocks = stat.st_blocks;
        return result;
}

ssize_t _read_(const int filedes, void *buffer, size_t nbyte) {
        return (int)syscall_impl(HONEY_SYS_READ, filedes, U32(buffer), nbyte,
                                 0);
}

ssize_t _pread_(const int filedes, void *buffer, size_t nbyte, off_t offset) {
        return (int)syscall_impl(HONEY_SYS_READ, filedes, U32(buffer), nbyte,
                                 offset);
}

ssize_t _write_(const int filedes, void *buffer, size_t nbyte) {
        return (int)syscall_impl(HONEY_SYS_WRITE, filedes, U32(buffer), nbyte,
                                 0);
}

ssize_t _pwrite_(const int filedes, void *buffer, size_t nbyte, off_t offset) {
        return (int)syscall_impl(HONEY_SYS_WRITE, filedes, U32(buffer), nbyte,
                                 offset);
}

int _symlink_(const char *target, const char *linkpath) {
        if (_create_(linkpath, FILE_TYPE_SYMLINK) < 0) {
                return -1;
        }
        int fd = _open_(linkpath, O_WRONLY | O_SYMLINK);
        if (fd < 0) {
                return -1;
        }
        _write_(fd, (void *)target, strlen(target));
        _close_(fd);
        return 0;
}

pid_t _fork_() { return (int)syscall_impl(HONEY_SYS_FORK, 0, 0, 0, 0); }

int _open_(const char *path, const int oflag, ...) {
        int retval = (int)syscall_impl(HONEY_SYS_OPEN, U32(path), oflag, 0, 0);
        if (retval >= 0 || !(oflag & O_CREAT)) {
                if (retval >= 0) {
                        set_fd_mode(retval, oflag);
                }
                return retval;
        }
        retval = _create_(path, FILE_TYPE_FILE);
        if (retval < 0) {
                return retval;
        }
        retval = (int)syscall_impl(HONEY_SYS_OPEN, U32(path), oflag, 0, 0);
        if (retval >= 0) {
                set_fd_mode(retval, oflag);
        }
        return retval;
}

int _execv_(const char *path, char *const argv[]) {
        int fd = open(path, 0);
        return (int)syscall_impl(HONEY_SYS_EXEC, fd, 0, 0, 0);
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

int _execve_(const char *path, char *const argv[], char *const env[]) {
        (void)argv;
        (void)env;
        int fd = open(path, 0);
        return (int)syscall_impl(HONEY_SYS_EXEC, fd, 0, 0, 0);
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
        char filename[100];
        snprintf(filename, sizeof(filename) - 1, "/proc/%i/status", pid);
        int fd = _open_(filename, O_RDONLY);
        _read_(fd, status, 4);
        _close_(fd);
        return 0;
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

int _pipe_(int fd[2]) {
        if (!fd) {
                return -EFAULT;
        }
        int rfd = _open_("/kernel/pipe", O_RDONLY);
        if (rfd < 0) {
                return -EMFILE;
        }
        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", rfd);
        int wfd = _open_(path, O_WRONLY);
        if (wfd < 0) {
                _close_(rfd);
                return -EMFILE;
        }
        fd[0] = rfd;
        fd[1] = wfd;
        set_fd_mode(rfd, O_RDONLY);
        set_fd_mode(wfd, O_WRONLY);
        return 0;
}

int _pipe2_(int fd[2], int flags) {
        if (flags & ~(O_CLOEXEC | O_NONBLOCK)) {
                return -EINVAL;
        }
        return _pipe_(fd);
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
        return newfd;
}

int _dup2_(int oldfd, int newfd) {
        if (oldfd < 0 || newfd < 0 || oldfd >= MAX_TRACKED_FDS || newfd >= MAX_TRACKED_FDS) {
                return -EBADF;
        }

        char path[32];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", oldfd);

        if (oldfd == newfd) {
                int probe = _open_(path, O_RDONLY);
                if (probe < 0) {
                        return -EBADF;
                }
                _close_(probe);
                return newfd;
        }

        int mode = get_fd_mode(oldfd);

        int probe = _open_(path, mode);
        if (probe < 0) {
                return -EBADF;
        }

        if (probe == newfd) {
                set_fd_mode(newfd, mode);
                return newfd;
        }

        _close_(probe);
        _close_(newfd);

        int tmp_count = 0;
        int target_fd = -1;

        while (1) {
                int next_fd = _open_(path, mode);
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
                return newfd;
        }
        return -EMFILE;
}

int _dup3_(int oldfd, int newfd, int flags) {
        if (oldfd == newfd) {
                return -EINVAL;
        }
        if (flags & ~O_CLOEXEC) {
                return -EINVAL;
        }
        return _dup2_(oldfd, newfd);
}

long translate_call(long n, long a1, long a2, long a3, long a4, long a5,
                    long a6) {
        switch (n) {
        case SYS_open:
        case SYS_openat:
                return _open_(PTR(a1), a2);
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
        case SYS_execve:
                return _execve_(PTR(a1), PTR(a2), PTR(a3));
        case SYS_mmap:
                return U32(_mmap_(PTR(a1), a2, a3, a4, a5, a6));
        case SYS_mmap2:
                return U32(_mmap_(PTR(a1), a2, a3, a4, a5, a6 << 12));
        case SYS_munmap:
                return _munmap_(PTR(a1), a2);
        case SYS_fork:
                return _fork_();
        case SYS_mkdir:
                return _mkdir_(PTR(a1), a2);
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
        case SYS_set_thread_area:
                return (long)syscall_impl(HONEY_SYS_SET_GP, a1, 0, 0, 0);
        case SYS_get_thread_area:
                __asm__("movl %%gs:0,%0" : "=r"(tp));
                return (long)tp;
        case SYS_fstat:
                return _fstat_(a1, PTR(a2));
        case SYS_statx:
                // DRAFT, can be way more complicated!
                return _statx_(a1, PTR(a5));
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
        default:;
        }
        return 0;
}
