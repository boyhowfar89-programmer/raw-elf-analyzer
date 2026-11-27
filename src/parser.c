/*
 * Raw ELF-64 Binary Analyzer & Security Auditor
 * File: parser.c - ELF Header and Section Header (.shstrtab) dissection engine
 *
 * Copyright (C) 2026 boyhowfar <boyhowfar89@gmail.com>
 * License: MIT
 */


#include <elf.h>
#include <stdio.h>
#include "../include/analyzer.h"
#include "../include/colors.h"


void print_elf_header(const ElfContext *ctx)
{
printf(CYAN "\n==== ELF HEADER ====\n" RESET);
printf("Entry Point Address: 0x%lx\n", ctx->ehdr->e_entry);
printf("Machine Architecture ID: %u\n", ctx->ehdr->e_machine);
printf("Program Header Offset: %lu (Count: %u)\n", ctx->ehdr->e_phoff,  ctx->ehdr->e_phnum);
printf("Section Header Offset: %lu\n", ctx->ehdr->e_shoff);

}

void print_section_headers(const ElfContext *ctx)
{
 printf(CYAN "\n==== SECTION HEADERS ====\n" RESET);

Elf64_Shdr *shdr = (Elf64_Shdr *)(ctx->data + ctx->ehdr->e_shoff);

// Find the Section header table
Elf64_Shdr *shstrtab = &shdr[ctx->ehdr->e_shstrndx];
const char *strtab = (const char *)(ctx->data + shstrtab->sh_offset);

// Loop Through , Resolve the name and we print each row cleanly aligned
for (int i=0; i < ctx->ehdr->e_shnum; i++){

// Resolve the name
const char *name = strtab + shdr[i].sh_name;

// Print each row cleanly aligned
printf("[%2d] %-18s 0x%-8lx 0x%-8lx %lu\n", i, name, shdr[i].sh_addr, shdr[i].sh_offset, shdr[i].sh_size);
}

}

