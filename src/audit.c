
#include <stdio.h>
#include <stdbool.h>

#include "../include/analyzer.h"
#include "../include/colors.h"

void run_security_audit(const ElfContext *ctx)
{
// Banners
printf(CYAN "\n==== SECURITY & EXPLOIT MITIGATION AUDIT ====\n" RESET);

// Point to the Program Header Table
Elf64_Phdr *phdr = (Elf64_Phdr *)(ctx->data + ctx->ehdr->e_phoff);

// Create 2 boolean tracking flags
bool nx_enabled = true;
bool has_rwx = false;

// Check PIE (Position Independent Executable/ASLR Support)
if (ctx->ehdr->e_type == ET_DYN){
  printf(GREEN "[PASS] PIE Enabled (ASLR Supported)\n" RESET);
}else if (ctx->ehdr->e_type == ET_EXEC){
printf(RED "[WARN] No PIE (Fixed Base Address)\n" RESET);
}

// Loop Through all Program Headers
for (int i = 0; i < ctx->ehdr->e_phnum; i++){

if (phdr[i].p_type == PT_GNU_STACK && phdr[i].p_flags & PF_X){
   nx_enabled = false;
}

if (phdr[i].p_type == PT_LOAD && phdr[i].p_flags & PF_W && phdr[i].p_flags & PF_X){
  has_rwx = true;
}

}

// Print Final Audit Verdicts
if (nx_enabled){
  printf(GREEN "[PASS] NX Stack Enabled (Non-Executable Stack\n" RESET);
} else {
  printf(RED "[VULN] NX Disabled (Executable Stack Found\n" RESET );
}

if (has_rwx){
  printf(RED "[VULN] RWX Loadable Segment Detected (Shellcode Risk!)\n" RESET);
} else { 
  printf(GREEN "[PASS] No RWX Loadable Segment Found\n" RESET);
}


}
