
#ifndef ANALYZER_H
#define ANALYZER_H

#include <elf.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint8_t *data;
    size_t size;
    Elf64_Ehdr *ehdr;
} ElfContext;

void print_elf_header(const ElfContext *ctx);
void print_section_headers(const ElfContext *ctx);
void run_security_audit(const ElfContext *ctx);

#endif
