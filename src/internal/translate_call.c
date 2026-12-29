//
// Created by lukas on 9/22/25.
//
#include "sys/wait.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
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
static char fd_paths[MAX_TRACKED_FDS][192];
static int fd_modes_initialized = 0;
static int dup_tmp_fds[MAX_TRACKED_FDS];

static void set_fd_path(int fd, const char *path) {
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                if (path && path[0] == '/') {
                        size_t len = strlen(path);
                        if (len >= sizeof(fd_paths[fd])) {
                                len = sizeof(fd_paths[fd]) - 1;
                        }
                        memcpy(fd_paths[fd], path, len);
                        fd_paths[fd][len] = '\0';
                } else {
                        fd_paths[fd][0] = '\0';
                }
        }
}

static void copy_fd_path(int oldfd, int newfd) {
        if (oldfd >= 0 && oldfd < MAX_TRACKED_FDS && newfd >= 0 &&
            newfd < MAX_TRACKED_FDS) {
                memcpy(fd_paths[newfd], fd_paths[oldfd], sizeof(fd_paths[newfd]));
        }
}

static void clear_fd_path(int fd) {
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                fd_paths[fd][0] = '\0';
        }
}

static const char *_resolve_at_(int dirfd, const char *path, char *out,
                                size_t out_sz) {
        if (!path || !path[0]) {
                return path;
        }
        if (path[0] == '/') {
                return path;
        }
        if (dirfd >= 0 && dirfd < MAX_TRACKED_FDS && fd_paths[dirfd][0] == '/') {
                size_t dlen = strlen(fd_paths[dirfd]);
                if (dlen > 0 && fd_paths[dirfd][dlen - 1] == '/') {
                        snprintf(out, out_sz, "%s%s", fd_paths[dirfd], path);
                } else {
                        snprintf(out, out_sz, "%s/%s", fd_paths[dirfd], path);
                }
                return out;
        }
        if (dirfd == AT_FDCWD) {
                snprintf(out, out_sz, "/%s", path);
                return out;
        }
        return NULL;
}

enum SockState {
        SOCK_NONE = 0,
        SOCK_UNBOUND = 1,
        SOCK_TCP_LISTENER = 2,
        SOCK_TCP_CONN = 3,
        SOCK_UDP_DGRAM = 4,
};

typedef struct {
        uint8_t state;
        uint8_t sock_type;
        uint8_t has_peer;
        uint8_t has_local;
        uint32_t local_ip;    // network byte order
        uint16_t local_port;  // host byte order
        uint32_t peer_ip;     // network byte order
        uint16_t peer_port;   // host byte order
        int64_t rcv_timeout_ms;
        int64_t snd_timeout_ms;
} SockInfo;

static SockInfo sock_table[MAX_TRACKED_FDS];

static void clear_sock_info(int fd) {
        if (fd >= 0 && fd < MAX_TRACKED_FDS) {
                memset(&sock_table[fd], 0, sizeof(SockInfo));
                sock_table[fd].rcv_timeout_ms = -1;
                sock_table[fd].snd_timeout_ms = -1;
        }
}

static void copy_sock_info(int oldfd, int newfd) {
        if (oldfd >= 0 && oldfd < MAX_TRACKED_FDS && newfd >= 0 &&
            newfd < MAX_TRACKED_FDS) {
                sock_table[newfd] = sock_table[oldfd];
        }
}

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
        clear_fd_path(fildes);
        clear_sock_info(fildes);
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
                char resolved_buf[256];
                const char *full =
                    _resolve_at_(dirfd, path, resolved_buf, sizeof(resolved_buf));
                if (!full) {
                        return -EBADF;
                }
                int open_flags = O_RDONLY;
                if (flags & AT_SYMLINK_NOFOLLOW) {
                        open_flags |= O_SYMLINK;
                }
                int fd = _open_(full, open_flags);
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

static ssize_t _readlink_(const char *path, char *buf, size_t bufsiz) {
        if (!path || !buf) {
                return -EFAULT;
        }
        if (bufsiz == 0) {
                return -EINVAL;
        }
        int fd = _open_(path, O_RDONLY | O_SYMLINK | O_CLOEXEC);
        if (fd < 0) {
                return fd;
        }
        struct stat st;
        memset(&st, 0, sizeof(st));
        if (_fstat_(fd, &st) == 0 && st.st_mode != 0 && !S_ISLNK(st.st_mode)) {
                _close_(fd);
                return -EINVAL;
        }
        ssize_t n = _read_(fd, buf, bufsiz);
        _close_(fd);
        while (n > 0 && buf[n - 1] == '\0') {
                n--;
        }
        return n;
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
                set_fd_path(retval, path);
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
                set_fd_path(retval, path);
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
                copy_fd_path(oldfd, result_fd);
                copy_sock_info(oldfd, result_fd);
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
        copy_fd_path(oldfd, newfd);
        copy_sock_info(oldfd, newfd);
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
                copy_fd_path(oldfd, newfd);
                copy_sock_info(oldfd, newfd);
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
                copy_fd_path(oldfd, newfd);
                copy_sock_info(oldfd, newfd);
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

// --- BSD Sockets & Datagrams over /net/{tcp,udp} ---

static uint16_t _bswap16_(uint16_t v) {
        return (uint16_t)((v >> 8) | (v << 8));
}

static void _format_ipv4_nbo_(uint32_t ip_nbo, char *buf, size_t len) {
        const uint8_t *b = (const uint8_t *)&ip_nbo;
        snprintf(buf, len, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static int _parse_ipv4_nbo_(const char *s, uint32_t *out_nbo) {
        unsigned int a = 0, b = 0, c = 0, d = 0;
        if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
                return -1;
        }
        if (a > 255 || b > 255 || c > 255 || d > 255) {
                return -1;
        }
        uint8_t bytes[4] = {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d};
        memcpy(out_nbo, bytes, 4);
        return 0;
}

static int _swap_fd_preserve_flags_(int target_fd, int new_fd) {
        if (target_fd < 0 || target_fd >= MAX_TRACKED_FDS || new_fd < 0) {
                return -EBADF;
        }
        SockInfo saved = sock_table[target_fd];
        uint32_t old_flags = 0;
        (void)_fdinfo_read_(target_fd, &old_flags);

        if (new_fd != target_fd) {
                int rc = _dup2_flags_(
                    new_fd, target_fd,
                    (old_flags & FD_CLOEXEC) ? O_CLOEXEC : 0);
                _close_(new_fd);
                if (rc < 0) {
                        return rc;
                }
        }
        (void)_fdinfo_write_(target_fd, old_flags);
        sock_table[target_fd] = saved;
        return 0;
}

static uint16_t _fd_rdev_port_(int fd) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        if (_fstat_(fd, &st) == 0) {
                return (uint16_t)(st.st_rdev & 0xFFFF);
        }
        return 0;
}

static int _socket_(int domain, int type, int protocol) {
        (void)protocol;
        if (domain != AF_INET) {
                return -EAFNOSUPPORT;
        }
        int base_type = type & 0xF;
        if (base_type != SOCK_STREAM && base_type != SOCK_DGRAM) {
                return -EPROTONOSUPPORT;
        }
        int open_flags = O_RDWR;
        if (type & SOCK_CLOEXEC) open_flags |= O_CLOEXEC;
        if (type & SOCK_NONBLOCK) open_flags |= O_NONBLOCK;

        int fd = _open_("/kernel/null", open_flags);
        if (fd < 0) {
                return fd;
        }
        if (fd >= MAX_TRACKED_FDS) {
                _close_(fd);
                return -EMFILE;
        }
        clear_sock_info(fd);
        sock_table[fd].state = SOCK_UNBOUND;
        sock_table[fd].sock_type = (uint8_t)base_type;
        return fd;
}

static int _ensure_udp_dgram_(int fd, uint32_t local_ip_nbo, uint16_t req_port) {
        char path[64];
        snprintf(path, sizeof(path), "/net/udp/dgram/%u", (unsigned)req_port);
        int real_fd = _open_(path, O_RDWR);
        if (real_fd < 0) {
                return real_fd;
        }
        uint16_t bound_port = _fd_rdev_port_(real_fd);
        if (bound_port == 0) {
                bound_port = req_port;
        }
        int rc = _swap_fd_preserve_flags_(fd, real_fd);
        if (rc < 0) {
                return rc;
        }
        sock_table[fd].state = SOCK_UDP_DGRAM;
        sock_table[fd].local_ip = local_ip_nbo;
        sock_table[fd].local_port = bound_port;
        sock_table[fd].has_local = 1;
        return 0;
}

static int _bind_(int fd, const struct sockaddr *addr, socklen_t addrlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (!addr || addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
                return -EINVAL;
        }
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if (sin->sin_family != AF_INET) {
                return -EAFNOSUPPORT;
        }
        uint16_t req_port = _bswap16_(sin->sin_port);
        uint32_t local_ip = sin->sin_addr.s_addr;

        if (sock_table[fd].sock_type == SOCK_STREAM) {
                if (sock_table[fd].state != SOCK_UNBOUND) {
                        return -EINVAL;
                }
                char path[64];
                snprintf(path, sizeof(path), "/net/tcp/bind/%u",
                         (unsigned)req_port);
                int real_fd = _open_(path, O_RDWR);
                if (real_fd < 0) {
                        return real_fd;
                }
                uint16_t bound_port = _fd_rdev_port_(real_fd);
                if (bound_port == 0) {
                        bound_port = req_port;
                }
                int rc = _swap_fd_preserve_flags_(fd, real_fd);
                if (rc < 0) {
                        return rc;
                }
                sock_table[fd].state = SOCK_TCP_LISTENER;
                sock_table[fd].local_ip = local_ip;
                sock_table[fd].local_port = bound_port;
                sock_table[fd].has_local = 1;
                return 0;
        } else if (sock_table[fd].sock_type == SOCK_DGRAM) {
                if (sock_table[fd].state != SOCK_UNBOUND) {
                        return -EINVAL;
                }
                return _ensure_udp_dgram_(fd, local_ip, req_port);
        }
        return -EOPNOTSUPP;
}

static int _listen_(int fd, int backlog) {
        (void)backlog;
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (sock_table[fd].sock_type != SOCK_STREAM) {
                return -EOPNOTSUPP;
        }
        if (sock_table[fd].state == SOCK_UNBOUND) {
                struct sockaddr_in any;
                memset(&any, 0, sizeof(any));
                any.sin_family = AF_INET;
                return _bind_(fd, (const struct sockaddr *)&any, sizeof(any));
        }
        if (sock_table[fd].state != SOCK_TCP_LISTENER) {
                return -EINVAL;
        }
        return 0;
}

static int _accept4_(int fd, struct sockaddr *addr, socklen_t *addrlen,
                     int flags) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (sock_table[fd].state != SOCK_TCP_LISTENER) {
                return -EINVAL;
        }
        char line[128];
        ssize_t n = _read_(fd, line, sizeof(line) - 1);
        if (n < 0) {
                return (int)n;
        }
        if (n == 0) {
                return -EINVAL;
        }
        line[n] = '\0';

        char conn_path[64];
        char peer_ip_str[32];
        unsigned int peer_port_u = 0;
        if (sscanf(line, "%63s %31s %u", conn_path, peer_ip_str,
                   &peer_port_u) != 3) {
                return -EIO;
        }

        int open_flags = O_RDWR;
        if (flags & SOCK_CLOEXEC) open_flags |= O_CLOEXEC;
        if (flags & SOCK_NONBLOCK) open_flags |= O_NONBLOCK;

        int client_fd = _open_(conn_path, open_flags);
        if (client_fd < 0) {
                return client_fd;
        }
        if (client_fd >= MAX_TRACKED_FDS) {
                _close_(client_fd);
                return -EMFILE;
        }

        uint32_t peer_ip = 0;
        (void)_parse_ipv4_nbo_(peer_ip_str, &peer_ip);
        uint16_t peer_port = (uint16_t)peer_port_u;

        clear_sock_info(client_fd);
        sock_table[client_fd].state = SOCK_TCP_CONN;
        sock_table[client_fd].sock_type = SOCK_STREAM;
        sock_table[client_fd].local_ip = sock_table[fd].local_ip;
        sock_table[client_fd].local_port = sock_table[fd].local_port;
        sock_table[client_fd].has_local = 1;
        sock_table[client_fd].peer_ip = peer_ip;
        sock_table[client_fd].peer_port = peer_port;
        sock_table[client_fd].has_peer = 1;

        if (addr && addrlen && *addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
                struct sockaddr_in *sin = (struct sockaddr_in *)addr;
                memset(sin, 0, sizeof(*sin));
                sin->sin_family = AF_INET;
                sin->sin_port = _bswap16_(peer_port);
                sin->sin_addr.s_addr = peer_ip;
                *addrlen = sizeof(struct sockaddr_in);
        }
        return client_fd;
}

static int _connect_(int fd, const struct sockaddr *addr, socklen_t addrlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (!addr || addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
                return -EINVAL;
        }
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if (sin->sin_family != AF_INET) {
                return -EAFNOSUPPORT;
        }
        uint32_t dst_ip = sin->sin_addr.s_addr;
        uint16_t dst_port = _bswap16_(sin->sin_port);

        if (sock_table[fd].sock_type == SOCK_STREAM) {
                char ip_str[24];
                char path[64];
                _format_ipv4_nbo_(dst_ip, ip_str, sizeof(ip_str));
                snprintf(path, sizeof(path), "/net/tcp/%s/%u", ip_str,
                         (unsigned)dst_port);
                int real_fd = _open_(path, O_RDWR);
                if (real_fd < 0) {
                        return real_fd == -ENOENT ? -ECONNREFUSED : real_fd;
                }
                uint16_t local_port = _fd_rdev_port_(real_fd);
                int rc = _swap_fd_preserve_flags_(fd, real_fd);
                if (rc < 0) {
                        return rc;
                }
                sock_table[fd].state = SOCK_TCP_CONN;
                sock_table[fd].local_port = local_port;
                sock_table[fd].has_local = 1;
                sock_table[fd].peer_ip = dst_ip;
                sock_table[fd].peer_port = dst_port;
                sock_table[fd].has_peer = 1;
                return 0;
        } else if (sock_table[fd].sock_type == SOCK_DGRAM) {
                if (sock_table[fd].state == SOCK_UNBOUND) {
                        int rc = _ensure_udp_dgram_(fd, 0, 0);
                        if (rc < 0) {
                                return rc;
                        }
                }
                sock_table[fd].peer_ip = dst_ip;
                sock_table[fd].peer_port = dst_port;
                sock_table[fd].has_peer = 1;
                return 0;
        }
        return -EOPNOTSUPP;
}

static ssize_t _sendto_(int fd, const void *buf, size_t len, int flags,
                        const struct sockaddr *dest_addr, socklen_t addrlen) {
        (void)flags;
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (sock_table[fd].sock_type == SOCK_STREAM) {
                if (sock_table[fd].state != SOCK_TCP_CONN) {
                        return -ENOTCONN;
                }
                return _write_(fd, (void *)buf, len);
        }
        if (sock_table[fd].sock_type == SOCK_DGRAM) {
                if (sock_table[fd].state == SOCK_UNBOUND) {
                        int rc = _ensure_udp_dgram_(fd, 0, 0);
                        if (rc < 0) {
                                return rc;
                        }
                }
                uint32_t dst_ip = 0;
                uint16_t dst_port = 0;
                if (dest_addr &&
                    addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
                        const struct sockaddr_in *sin =
                            (const struct sockaddr_in *)dest_addr;
                        if (sin->sin_family != AF_INET) {
                                return -EAFNOSUPPORT;
                        }
                        dst_ip = sin->sin_addr.s_addr;
                        dst_port = _bswap16_(sin->sin_port);
                } else if (sock_table[fd].has_peer) {
                        dst_ip = sock_table[fd].peer_ip;
                        dst_port = sock_table[fd].peer_port;
                } else {
                        return -EDESTADDRREQ;
                }

                size_t total = 6 + len;
                uint8_t stack_frame[1506];
                uint8_t *frame =
                    total <= sizeof(stack_frame) ? stack_frame : malloc(total);
                if (!frame) {
                        return -ENOMEM;
                }
                memcpy(frame, &dst_ip, 4);
                frame[4] = (uint8_t)(dst_port >> 8);
                frame[5] = (uint8_t)(dst_port & 0xFF);
                if (len > 0 && buf) {
                        memcpy(frame + 6, buf, len);
                }
                ssize_t w = _write_(fd, frame, total);
                if (frame != stack_frame) {
                        free(frame);
                }
                if (w < 0) {
                        return w;
                }
                return (ssize_t)len;
        }
        return -EOPNOTSUPP;
}

static ssize_t _recvfrom_(int fd, void *buf, size_t len, int flags,
                          struct sockaddr *src_addr, socklen_t *addrlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }

        // Apply MSG_DONTWAIT or SO_RCVTIMEO
        uint32_t saved_fd_flags = 0;
        int temp_nonblock = 0;
        if (flags & MSG_DONTWAIT) {
                if (_fdinfo_read_(fd, &saved_fd_flags) == 0 &&
                    !(saved_fd_flags & O_NONBLOCK)) {
                        _fdinfo_write_(fd, saved_fd_flags | O_NONBLOCK);
                        temp_nonblock = 1;
                }
        } else if (sock_table[fd].rcv_timeout_ms >= 0) {
                uint32_t cur_flags = 0;
                if (_fdinfo_read_(fd, &cur_flags) == 0 &&
                    !(cur_flags & O_NONBLOCK)) {
                        struct pollfd pfd;
                        pfd.fd = fd;
                        pfd.events = POLLIN;
                        pfd.revents = 0;
                        int pr = _poll_ms_(&pfd, 1,
                                           sock_table[fd].rcv_timeout_ms);
                        if (pr == 0) {
                                return -EAGAIN;
                        }
                        if (pr < 0) {
                                return pr;
                        }
                }
        }

        ssize_t result = -EINVAL;
        if (sock_table[fd].sock_type == SOCK_STREAM) {
                if (sock_table[fd].state != SOCK_TCP_CONN) {
                        result = -ENOTCONN;
                } else {
                        result = _read_(fd, buf, len);
                        if (result >= 0 && src_addr && addrlen &&
                            *addrlen >= (socklen_t)sizeof(struct sockaddr_in) &&
                            sock_table[fd].has_peer) {
                                struct sockaddr_in *sin =
                                    (struct sockaddr_in *)src_addr;
                                memset(sin, 0, sizeof(*sin));
                                sin->sin_family = AF_INET;
                                sin->sin_port =
                                    _bswap16_(sock_table[fd].peer_port);
                                sin->sin_addr.s_addr = sock_table[fd].peer_ip;
                                *addrlen = sizeof(struct sockaddr_in);
                        }
                }
        } else if (sock_table[fd].sock_type == SOCK_DGRAM) {
                if (sock_table[fd].state != SOCK_UDP_DGRAM) {
                        result = -EINVAL;
                } else {
                        uint8_t frame[2054];
                        while (1) {
                                ssize_t n = _read_(fd, frame, sizeof(frame));
                                if (n < 0) {
                                        result = n;
                                        break;
                                }
                                if (n < 6) {
                                        result = 0;
                                        break;
                                }
                                uint32_t sip = 0;
                                memcpy(&sip, frame, 4);
                                uint16_t sport =
                                    (uint16_t)(((uint16_t)frame[4] << 8) |
                                               frame[5]);
                                if (sock_table[fd].has_peer &&
                                    (sip != sock_table[fd].peer_ip ||
                                     sport != sock_table[fd].peer_port)) {
                                        continue;
                                }
                                size_t payload_len = (size_t)(n - 6);
                                size_t to_copy =
                                    payload_len < len ? payload_len : len;
                                if (to_copy > 0 && buf) {
                                        memcpy(buf, frame + 6, to_copy);
                                }
                                if (src_addr && addrlen &&
                                    *addrlen >=
                                        (socklen_t)sizeof(struct sockaddr_in)) {
                                        struct sockaddr_in *sin =
                                            (struct sockaddr_in *)src_addr;
                                        memset(sin, 0, sizeof(*sin));
                                        sin->sin_family = AF_INET;
                                        sin->sin_port = _bswap16_(sport);
                                        sin->sin_addr.s_addr = sip;
                                        *addrlen = sizeof(struct sockaddr_in);
                                }
                                result = (ssize_t)to_copy;
                                break;
                        }
                }
        }

        if (temp_nonblock) {
                _fdinfo_write_(fd, saved_fd_flags);
        }
        return result;
}

static ssize_t _sendmsg_(int fd, const struct msghdr *msg, int flags) {
        if (!msg) {
                return -EFAULT;
        }
        if (msg->msg_iovlen == 1) {
                return _sendto_(fd, msg->msg_iov[0].iov_base,
                                msg->msg_iov[0].iov_len, flags,
                                (const struct sockaddr *)msg->msg_name,
                                msg->msg_namelen);
        }
        size_t total = 0;
        for (int i = 0; i < msg->msg_iovlen; i++) {
                total += msg->msg_iov[i].iov_len;
        }
        uint8_t *tmp = total ? (uint8_t *)malloc(total) : NULL;
        if (total && !tmp) {
                return -ENOMEM;
        }
        size_t off = 0;
        for (int i = 0; i < msg->msg_iovlen; i++) {
                if (msg->msg_iov[i].iov_len > 0) {
                        memcpy(tmp + off, msg->msg_iov[i].iov_base,
                               msg->msg_iov[i].iov_len);
                        off += msg->msg_iov[i].iov_len;
                }
        }
        ssize_t res = _sendto_(fd, tmp, total, flags,
                               (const struct sockaddr *)msg->msg_name,
                               msg->msg_namelen);
        if (tmp) free(tmp);
        return res;
}

static ssize_t _recvmsg_(int fd, struct msghdr *msg, int flags) {
        if (!msg) {
                return -EFAULT;
        }
        msg->msg_controllen = 0;
        msg->msg_flags = 0;
        if (msg->msg_iovlen == 1) {
                socklen_t alen = msg->msg_namelen;
                ssize_t r = _recvfrom_(fd, msg->msg_iov[0].iov_base,
                                       msg->msg_iov[0].iov_len, flags,
                                       (struct sockaddr *)msg->msg_name,
                                       msg->msg_name ? &alen : NULL);
                if (r >= 0 && msg->msg_name) {
                        msg->msg_namelen = alen;
                }
                return r;
        }
        size_t total = 0;
        for (int i = 0; i < msg->msg_iovlen; i++) {
                total += msg->msg_iov[i].iov_len;
        }
        uint8_t *tmp = total ? (uint8_t *)malloc(total) : NULL;
        if (total && !tmp) {
                return -ENOMEM;
        }
        socklen_t alen = msg->msg_namelen;
        ssize_t r = _recvfrom_(fd, tmp, total, flags,
                               (struct sockaddr *)msg->msg_name,
                               msg->msg_name ? &alen : NULL);
        if (r > 0) {
                if (msg->msg_name) {
                        msg->msg_namelen = alen;
                }
                size_t rem = (size_t)r;
                size_t off = 0;
                for (int i = 0; i < msg->msg_iovlen && rem > 0; i++) {
                        size_t chunk = msg->msg_iov[i].iov_len < rem
                                           ? msg->msg_iov[i].iov_len
                                           : rem;
                        if (chunk > 0) {
                                memcpy(msg->msg_iov[i].iov_base, tmp + off,
                                       chunk);
                                off += chunk;
                                rem -= chunk;
                        }
                }
        }
        if (tmp) free(tmp);
        return r;
}

static int _getsockname_(int fd, struct sockaddr *addr, socklen_t *addrlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (!addr || !addrlen ||
            *addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
                return -EINVAL;
        }
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        memset(sin, 0, sizeof(*sin));
        sin->sin_family = AF_INET;
        sin->sin_port = _bswap16_(sock_table[fd].local_port);
        sin->sin_addr.s_addr = sock_table[fd].local_ip;
        *addrlen = sizeof(struct sockaddr_in);
        return 0;
}

static int _getpeername_(int fd, struct sockaddr *addr, socklen_t *addrlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (!sock_table[fd].has_peer) {
                return -ENOTCONN;
        }
        if (!addr || !addrlen ||
            *addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
                return -EINVAL;
        }
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        memset(sin, 0, sizeof(*sin));
        sin->sin_family = AF_INET;
        sin->sin_port = _bswap16_(sock_table[fd].peer_port);
        sin->sin_addr.s_addr = sock_table[fd].peer_ip;
        *addrlen = sizeof(struct sockaddr_in);
        return 0;
}

static int _setsockopt_(int fd, int level, int optname, const void *optval,
                        socklen_t optlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (level == SOL_SOCKET) {
                if ((optname == SO_RCVTIMEO || optname == 20) && optval) {
                        int64_t sec = 0, usec = 0;
                        if (optlen >= 16) {
                                const struct timeval *tv =
                                    (const struct timeval *)optval;
                                sec = tv->tv_sec;
                                usec = tv->tv_usec;
                        } else if (optlen >= 8) {
                                const long *tv32 = (const long *)optval;
                                sec = tv32[0];
                                usec = tv32[1];
                        }
                        if (sec == 0 && usec == 0) {
                                sock_table[fd].rcv_timeout_ms = -1;
                        } else {
                                sock_table[fd].rcv_timeout_ms =
                                    sec * 1000LL + (usec + 999LL) / 1000LL;
                        }
                        return 0;
                }
                if ((optname == SO_SNDTIMEO || optname == 21) && optval) {
                        return 0;
                }
                return 0;
        }
        if (level == IPPROTO_TCP || level == IPPROTO_IP) {
                return 0;
        }
        return 0;
}

static int _getsockopt_(int fd, int level, int optname, void *optval,
                        socklen_t *optlen) {
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        if (!optval || !optlen || *optlen < (socklen_t)sizeof(int)) {
                return -EINVAL;
        }
        int val = 0;
        if (level == SOL_SOCKET) {
                switch (optname) {
                case SO_ERROR:
                        val = 0;
                        break;
                case SO_TYPE:
                        val = sock_table[fd].sock_type;
                        break;
                case SO_ACCEPTCONN:
                        val = (sock_table[fd].state == SOCK_TCP_LISTENER) ? 1 : 0;
                        break;
                case SO_REUSEADDR:
                        val = 1;
                        break;
                default:
                        val = 0;
                        break;
                }
        }
        memcpy(optval, &val, sizeof(int));
        *optlen = sizeof(int);
        return 0;
}

static int _shutdown_(int fd, int how) {
        (void)how;
        if (fd < 0 || fd >= MAX_TRACKED_FDS ||
            sock_table[fd].state == SOCK_NONE) {
                return -ENOTSOCK;
        }
        return 0;
}

static ssize_t _readv_(int fd, const struct iovec *iov, int iovcnt) {
        if (iovcnt < 0) return -EINVAL;
        if (iovcnt == 0) return 0;
        if (fd >= 0 && fd < MAX_TRACKED_FDS &&
            sock_table[fd].state == SOCK_UDP_DGRAM) {
                struct msghdr msg;
                memset(&msg, 0, sizeof(msg));
                msg.msg_iov = (struct iovec *)iov;
                msg.msg_iovlen = iovcnt;
                return _recvmsg_(fd, &msg, 0);
        }
        ssize_t total = 0;
        for (int i = 0; i < iovcnt; i++) {
                if (iov[i].iov_len == 0) continue;
                ssize_t r = _read_(fd, iov[i].iov_base, iov[i].iov_len);
                if (r < 0) {
                        return total > 0 ? total : r;
                }
                total += r;
                if ((size_t)r < iov[i].iov_len) {
                        break;
                }
        }
        return total;
}

static long _socketcall_dispatch_(int call, const long *args) {
        if (!args) return -EFAULT;
        switch (call) {
        case 1:  return _socket_(args[0], args[1], args[2]);
        case 2:  return _bind_(args[0], PTR(args[1]), args[2]);
        case 3:  return _connect_(args[0], PTR(args[1]), args[2]);
        case 4:  return _listen_(args[0], args[1]);
        case 5:  return _accept4_(args[0], PTR(args[1]), PTR(args[2]), 0);
        case 6:  return _getsockname_(args[0], PTR(args[1]), PTR(args[2]));
        case 7:  return _getpeername_(args[0], PTR(args[1]), PTR(args[2]));
        case 9:  return _sendto_(args[0], PTR(args[1]), args[2], args[3], NULL, 0);
        case 10: return _recvfrom_(args[0], PTR(args[1]), args[2], args[3], NULL, NULL);
        case 11: return _sendto_(args[0], PTR(args[1]), args[2], args[3], PTR(args[4]), args[5]);
        case 12: return _recvfrom_(args[0], PTR(args[1]), args[2], args[3], PTR(args[4]), PTR(args[5]));
        case 13: return _shutdown_(args[0], args[1]);
        case 14: return _setsockopt_(args[0], args[1], args[2], PTR(args[3]), args[4]);
        case 15: return _getsockopt_(args[0], args[1], args[2], PTR(args[3]), PTR(args[4]));
        case 16: return _sendmsg_(args[0], PTR(args[1]), args[2]);
        case 17: return _recvmsg_(args[0], PTR(args[1]), args[2]);
        case 18: return _accept4_(args[0], PTR(args[1]), PTR(args[2]), args[3]);
        default: return -ENOSYS;
        }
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
        case SYS_openat: {
                char resolved_buf[256];
                const char *full =
                    _resolve_at_(a1, PTR(a2), resolved_buf, sizeof(resolved_buf));
                if (!full) return -EBADF;
                return _open_(full, a3);
        }
        case SYS_write:
                if (a1 >= 0 && a1 < MAX_TRACKED_FDS &&
                    sock_table[a1].state == SOCK_UDP_DGRAM) {
                        return _sendto_(a1, PTR(a2), a3, 0, NULL, 0);
                }
                return _write_(a1, PTR(a2), a3);
#ifdef SYS_pwrite64
        case SYS_pwrite64:
                return _pwrite_(a1, PTR(a2), a3, a4);
#elif defined(SYS_pwrite)
        case SYS_pwrite:
                return _pwrite_(a1, PTR(a2), a3, a4);
#endif
        case SYS_writev:
                if (a1 >= 0 && a1 < MAX_TRACKED_FDS &&
                    sock_table[a1].state == SOCK_UDP_DGRAM) {
                        struct msghdr msg;
                        memset(&msg, 0, sizeof(msg));
                        msg.msg_iov = (struct iovec *)PTR(a2);
                        msg.msg_iovlen = a3;
                        return _sendmsg_(a1, &msg, 0);
                }
                return _writev_(a1, PTR(a2), a3);
        case SYS_read:
                if (a1 >= 0 && a1 < MAX_TRACKED_FDS &&
                    sock_table[a1].state == SOCK_UDP_DGRAM) {
                        return _recvfrom_(a1, PTR(a2), a3, 0, NULL, NULL);
                }
                return _read_(a1, PTR(a2), a3);
#ifdef SYS_readv
        case SYS_readv:
                return _readv_(a1, PTR(a2), a3);
#endif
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
        case SYS_mkdirat: {
                char resolved_buf[256];
                const char *full =
                    _resolve_at_(a1, PTR(a2), resolved_buf, sizeof(resolved_buf));
                if (!full) return -EBADF;
                return _mkdir_(full, a3);
        }
#endif
        case SYS_symlink:
                return _symlink_(PTR(a1), PTR(a2));
        case SYS_symlinkat: {
                char resolved_buf[256];
                const char *full =
                    _resolve_at_(a2, PTR(a3), resolved_buf, sizeof(resolved_buf));
                if (!full) return -EBADF;
                return _symlink_(PTR(a1), full);
        }
#ifdef SYS_readlink
        case SYS_readlink:
                return _readlink_(PTR(a1), PTR(a2), a3);
#endif
#ifdef SYS_readlinkat
        case SYS_readlinkat: {
                char resolved_buf[256];
                const char *full =
                    _resolve_at_(a1, PTR(a2), resolved_buf, sizeof(resolved_buf));
                if (!full) return -EBADF;
                return _readlink_(full, PTR(a3), a4);
        }
#endif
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
#ifdef SYS_socket
        case SYS_socket:
                return _socket_(a1, a2, a3);
#endif
#ifdef SYS_bind
        case SYS_bind:
                return _bind_(a1, PTR(a2), a3);
#endif
#ifdef SYS_connect
        case SYS_connect:
                return _connect_(a1, PTR(a2), a3);
#endif
#ifdef SYS_listen
        case SYS_listen:
                return _listen_(a1, a2);
#endif
#ifdef SYS_accept4
        case SYS_accept4:
                return _accept4_(a1, PTR(a2), PTR(a3), a4);
#endif
#ifdef SYS_getsockname
        case SYS_getsockname:
                return _getsockname_(a1, PTR(a2), PTR(a3));
#endif
#ifdef SYS_getpeername
        case SYS_getpeername:
                return _getpeername_(a1, PTR(a2), PTR(a3));
#endif
#ifdef SYS_sendto
        case SYS_sendto:
                return _sendto_(a1, PTR(a2), a3, a4, PTR(a5), a6);
#endif
#ifdef SYS_recvfrom
        case SYS_recvfrom:
                return _recvfrom_(a1, PTR(a2), a3, a4, PTR(a5), PTR(a6));
#endif
#ifdef SYS_sendmsg
        case SYS_sendmsg:
                return _sendmsg_(a1, PTR(a2), a3);
#endif
#ifdef SYS_recvmsg
        case SYS_recvmsg:
                return _recvmsg_(a1, PTR(a2), a3);
#endif
#ifdef SYS_setsockopt
        case SYS_setsockopt:
                return _setsockopt_(a1, a2, a3, PTR(a4), a5);
#endif
#ifdef SYS_getsockopt
        case SYS_getsockopt:
                return _getsockopt_(a1, a2, a3, PTR(a4), PTR(a5));
#endif
#ifdef SYS_shutdown
        case SYS_shutdown:
                return _shutdown_(a1, a2);
#endif
#ifdef SYS_socketcall
        case SYS_socketcall:
                return _socketcall_dispatch_(a1, PTR(a2));
#endif
        default:;
        }
        return 0;
}
