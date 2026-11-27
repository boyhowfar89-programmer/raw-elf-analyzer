/* A Raw ELF-64 Analyzer
 * File: main.c - CLI entry point, file validation, and POSIX mmap lifecycle
 *
 * License: MIT
 * Copyright (C) 2026 boyhowfar <boyhowfar89@gmail.com>
 */


/* Here we bring the necessary Header files for this Project */
#include <stdio.h>
#include <stdlib.h>
#include <elf.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>

#include "../include/analyzer.h"
#include "../include/colors.h"


// Step 1: Open a command-line argument and bring in our binary file
int main(int argc, char *argv[])
{
 if (argc != 2 ){
fprintf(stderr, "Usage: %s <elf_file>\n", argv[0]);
     return 1;
 }

// Step 2: Open the binary file
int fd = open(argv[1], O_RDONLY);
 if (fd < 0){
   perror("open");
  return 1;
 }

// Step 3: Check the size of the binary file
struct stat st;
 if (fstat(fd, &st) < 0){
 perror("fstat");
  close(fd);
  return 1;
 }

 if ((size_t)st.st_size < sizeof(Elf64_Ehdr)){
  close(fd);
  return 1;
 }

// Step 4: Load our binary file into memory aka RAM
uint8_t *data = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (data == MAP_FAILED){
 perror("data");
  close(fd);
  return 1;
}

// Step 5: Cast to ELF Header
Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;

// Step 6: Validate Magic Bytes & 64-Bit Class
 if (ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
    ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
    ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
    ehdr->e_ident[EI_MAG3] != ELFMAG3 ||
    ehdr->e_ident[EI_CLASS] != ELFCLASS64){
 printf("Error: Not a valid 64-bit ELF file\n");
 munmap(data, st.st_size);
 close(fd);
  return 1;
}

// Step 7: Print Header Intel
ElfContext ctx = {
   .data = data,
   .size = st.st_size,
   .ehdr = ehdr
};
print_elf_header(&ctx);
print_section_headers(&ctx);
run_security_audit(&ctx);

// Step 8: Clean up
 munmap(data, st.st_size);
 close(fd);
 return 0;
}
