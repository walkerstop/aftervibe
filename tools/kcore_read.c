/*
 * aftervibe_kcore_read: reads kernel memory through /proc/kcore. Read-only,
 * and only on an explicitly claimed rooted reference headset.
 *
 *   zml_krd map                       the ranges kcore offers: virtual start, size, physical start
 *   zml_krd rd  <vaddr> <len>         bytes, eight to a line
 *   zml_krd phys <vaddr>              physical address and page frame of a direct-map address
 *   zml_krd pg  <pfn> <vmemmap> [n]   the struct page of a page frame, 64 bytes each
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAXPH 4096
#define PAGE_SIZE 64
#define A16 "016llx"

typedef unsigned long long u64;

static Elf64_Phdr ph[MAXPH];
static int nph;
static int fd;

static int load(void)
{
	Elf64_Ehdr eh;
	ssize_t n;

	fd = open("/proc/kcore", O_RDONLY);
	if (fd < 0) {
		printf("open /proc/kcore failed: %s\n", strerror(errno));
		return 1;
	}
	n = pread(fd, &eh, sizeof(eh), 0);
	if (n != (ssize_t)sizeof(eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64) {
		printf("kcore is not a 64-bit ELF file\n");
		return 1;
	}
	if (eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == PN_XNUM || eh.e_phnum > MAXPH) {
		printf("kcore: %u program headers of %u bytes: not a layout this tool reads\n",
		       eh.e_phnum, eh.e_phentsize);
		return 1;
	}
	nph = eh.e_phnum;
	n = pread(fd, ph, (size_t)nph * sizeof(ph[0]), (off_t)eh.e_phoff);
	if (n != (ssize_t)((size_t)nph * sizeof(ph[0]))) {
		printf("kcore: the program headers could not be read: %s\n", strerror(errno));
		return 1;
	}
	return 0;
}

static Elf64_Phdr *find(u64 v)
{
	int i;

	for (i = 0; i < nph; i++)
		if (ph[i].p_type == PT_LOAD && v >= ph[i].p_vaddr && v < ph[i].p_vaddr + ph[i].p_filesz)
			return &ph[i];
	return NULL;
}

static int kread(u64 v, void *buf, size_t len)
{
	Elf64_Phdr *p = find(v);

	if (!p)
		return -1;
	return pread(fd, buf, len, (off_t)(p->p_offset + (v - p->p_vaddr))) == (ssize_t)len ? 0 : -1;
}

static u64 num(const char *s)
{
	return strtoull(s, NULL, 0);
}

static void dump(u64 v, const unsigned char *b, size_t len)
{
	size_t i;

	for (i = 0; i < len; i += 8) {
		u64 w;

		memcpy(&w, b + i, sizeof(w));
		if (i % 32 == 0)
			printf("%" A16 ":", v + i);
		printf(" %" A16, w);
		if (i % 32 == 24)
			printf("\n");
	}
	if (len % 32)
		printf("\n");
}

int main(int argc, char **argv)
{
	unsigned char buf[4096];
	u64 v, vm;
	int i, n;

	if (argc < 2) {
		printf("usage: zml_krd map | rd <vaddr> <len> | phys <vaddr> | pg <pfn> <vmemmap> [n]\n");
		return 2;
	}
	if (load())
		return 2;
	if (!strcmp(argv[1], "map")) {
		for (i = 0; i < nph; i++)
			if (ph[i].p_type == PT_LOAD)
				printf("%3d vaddr %" A16 " size %" A16 "%s phys %" A16 "\n", i,
				       (u64)ph[i].p_vaddr, (u64)ph[i].p_filesz,
				       find(ph[i].p_vaddr) == &ph[i] ? "     " : "(shadowed)",
				       (u64)ph[i].p_paddr);
		return 0;
	}
	if (!strcmp(argv[1], "rd") && argc == 4) {
		v = num(argv[2]);
		n = (int)num(argv[3]);
		if (n < 1 || n > (int)sizeof(buf) || (v & 7)) {
			printf("REFUSED: 8 to %d bytes at an address divisible by 8\n", (int)sizeof(buf));
			return 2;
		}
		if (kread(v, buf, (size_t)n)) {
			printf("REFUSED: %" A16 " is in no range of kcore\n", v);
			return 2;
		}
		dump(v, buf, (size_t)n);
		return 0;
	}
	if (!strcmp(argv[1], "phys") && argc == 3) {
		Elf64_Phdr *p;

		v = num(argv[2]);
		p = find(v);
		if (!p || p->p_paddr == ~(Elf64_Addr)0) {
			printf("%" A16 ": no physical address%s\n", v, p ? "" : " (in no range of kcore)");
			return p ? 0 : 2;
		}
		printf("vaddr %" A16 " phys %" A16 " pfn %llu (0x%llx)\n", v,
		       (u64)(p->p_paddr + (v - p->p_vaddr)), (u64)((p->p_paddr + (v - p->p_vaddr)) >> 12),
		       (u64)((p->p_paddr + (v - p->p_vaddr)) >> 12));
		return 0;
	}
	if (!strcmp(argv[1], "pg") && argc >= 4) {
		v = num(argv[2]);
		vm = num(argv[3]);
		n = argc > 4 ? (int)num(argv[4]) : 1;
		if (n < 1 || n > 64) {
			printf("REFUSED: 1 to 64 pages\n");
			return 2;
		}
		for (i = 0; i < n; i++) {
			u64 a = vm + (v + (u64)i) * PAGE_SIZE;

			if (kread(a, buf, PAGE_SIZE)) {
				printf("REFUSED: the struct page of pfn %llu is in no range of kcore\n",
				       v + (u64)i);
				return 2;
			}
			printf("pfn %llu:\n", v + (u64)i);
			dump(a, buf, PAGE_SIZE);
		}
		return 0;
	}
	printf("usage: zml_krd map | rd <vaddr> <len> | phys <vaddr> | pg <pfn> <vmemmap> [n]\n");
	return 2;
}
