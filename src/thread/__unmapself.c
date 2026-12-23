#include "pthread_impl.h"
#include "atomic.h"
#include "syscall.h"
#include <fcntl.h>
/* cheat and reuse CRTJMP macro from dynlink code */
#include "dynlink.h"

static void *unmap_base;
static size_t unmap_size;
static char shared_stack[4096];

static void do_unmap()
{
	__syscall(SYS_munmap, unmap_base, unmap_size);
	int fd = __syscall(SYS_open, "/proc/self/threads/self/status", O_WRONLY);
	int zero = 0;
	a_store(&__thread_list_lock, 0);
	if (fd >= 0) {
		__syscall(SYS_write, fd, &zero, 4);
		__syscall(SYS_close, fd);
	}
	__syscall(SYS_exit, 0);
}

void __unmapself(void *base, size_t size)
{
	char *stack = shared_stack + sizeof shared_stack;
	stack -= (uintptr_t)stack % 16;
	unmap_base = base;
	unmap_size = size;
	CRTJMP(do_unmap, stack);
}
