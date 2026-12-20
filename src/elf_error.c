#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

void elfo_findings_init(ElfoFindingList *list, ElfoFinding *storage, size_t capacity) {
    if (!list) {
        return;
    }
    list->items = storage;
    list->capacity = (storage != NULL) ? capacity : 0u;
    list->count = 0u;
    list->dropped = 0u;
    list->warn_count = 0u;
    list->error_count = 0u;
    list->security_count = 0u;
}

void elfo_finding_push(ElfoFindingList *list,
                       ElfoSeverity severity,
                       ElfoStatus status,
                       int32_t segment_index,
                       uint64_t offset,
                       const char *code,
                       const char *message) {
    if (!list) {
        return;
    }
    if (severity == ELFO_SEV_WARN) {
        list->warn_count++;
    } else if (severity == ELFO_SEV_ERROR) {
        list->error_count++;
    } else if (severity == ELFO_SEV_SECURITY) {
        list->security_count++;
    }

    if (!list->items || list->count >= list->capacity) {
        list->dropped++;
        return;
    }

    ElfoFinding *f = &list->items[list->count++];
    f->severity = severity;
    f->status = status;
    f->segment_index = segment_index;
    f->offset = offset;
    snprintf(f->code, sizeof(f->code), "%s", code ? code : "ELFO-UNKNOWN");
    snprintf(f->message, sizeof(f->message), "%s", message ? message : "");
}

const char *elfo_status_str(ElfoStatus status) {
    switch (status) {
    case ELFO_OK:
        return "OK";
    case ELFO_ERR_INVALID_ARG:
        return "invalid argument";
    case ELFO_ERR_IO:
        return "I/O error";
    case ELFO_ERR_FILE_TOO_LARGE:
        return "file exceeds caller buffer capacity";
    case ELFO_ERR_TRUNCATED:
        return "truncated ELF file";
    case ELFO_ERR_BAD_MAGIC:
        return "invalid ELF magic bytes";
    case ELFO_ERR_UNSUPPORTED_CLASS:
        return "unsupported ELF class (only ELF64 supported)";
    case ELFO_ERR_UNSUPPORTED_ENDIAN:
        return "unsupported endianness (only little-endian supported)";
    case ELFO_ERR_BAD_VERSION:
        return "invalid ELF version";
    case ELFO_ERR_UNSUPPORTED_MACHINE:
        return "unsupported target machine (only x86-64 supported)";
    case ELFO_ERR_BAD_HEADER:
        return "malformed ELF header";
    case ELFO_ERR_OVERFLOW:
        return "integer overflow in offset or size calculation";
    case ELFO_ERR_OUT_OF_BOUNDS:
        return "table or segment exceeds file boundaries";
    case ELFO_ERR_BAD_PHDR:
        return "malformed program header";
    case ELFO_ERR_CAPACITY:
        return "caller output array capacity exceeded";
    case ELFO_ERR_BAD_SHDR:
        return "malformed section header";
    default:
        return "unknown error";
    }
}

const char *elfo_severity_str(ElfoSeverity severity) {
    switch (severity) {
    case ELFO_SEV_INFO:
        return "INFO";
    case ELFO_SEV_WARN:
        return "WARN";
    case ELFO_SEV_ERROR:
        return "ERROR";
    case ELFO_SEV_SECURITY:
        return "SECURITY";
    default:
        return "UNKNOWN";
    }
}

const char *elfo_class_str(uint8_t ei_class) {
    switch (ei_class) {
    case ELFO_ELFCLASSNONE:
        return "ELFNONE";
    case ELFO_ELFCLASS32:
        return "ELF32";
    case ELFO_ELFCLASS64:
        return "ELF64";
    default:
        return "UNKNOWN";
    }
}

const char *elfo_data_str(uint8_t ei_data) {
    switch (ei_data) {
    case ELFO_ELFDATANONE:
        return "NONE";
    case ELFO_ELFDATA2LSB:
        return "2's complement, little endian";
    case ELFO_ELFDATA2MSB:
        return "2's complement, big endian";
    default:
        return "UNKNOWN";
    }
}

const char *elfo_osabi_str(uint8_t ei_osabi) {
    switch (ei_osabi) {
    case 0u:
        return "UNIX - System V";
    case 1u:
        return "HP-UX";
    case 2u:
        return "NetBSD";
    case 3u:
        return "UNIX - GNU/Linux";
    case 9u:
        return "FreeBSD";
    case 12u:
        return "OpenBSD";
    default:
        return "Other/Unknown";
    }
}

const char *elfo_type_str(uint16_t e_type) {
    switch (e_type) {
    case ELFO_ET_NONE:
        return "NONE (No file type)";
    case ELFO_ET_REL:
        return "REL (Relocatable file)";
    case ELFO_ET_EXEC:
        return "EXEC (Executable file)";
    case ELFO_ET_DYN:
        return "DYN (Shared object / PIE)";
    case ELFO_ET_CORE:
        return "CORE (Core file)";
    default:
        if (e_type >= 0xFE00u && e_type <= 0xFEFFu) {
            return "OS-specific";
        }
        if (e_type >= 0xFF00u) {
            return "Processor-specific";
        }
        return "UNKNOWN";
    }
}

const char *elfo_machine_str(uint16_t e_machine) {
    switch (e_machine) {
    case 0u:
        return "None";
    case 3u:
        return "Intel 80386";
    case 40u:
        return "ARM";
    case 62u:
        return "Advanced Micro Devices X86-64";
    case 183u:
        return "AArch64";
    case 243u:
        return "RISC-V";
    default:
        return "Other/Unknown";
    }
}

const char *elfo_ptype_str(uint32_t p_type) {
    switch (p_type) {
    case ELFO_PT_NULL:
        return "NULL";
    case ELFO_PT_LOAD:
        return "LOAD";
    case ELFO_PT_DYNAMIC:
        return "DYNAMIC";
    case ELFO_PT_INTERP:
        return "INTERP";
    case ELFO_PT_NOTE:
        return "NOTE";
    case ELFO_PT_SHLIB:
        return "SHLIB";
    case ELFO_PT_PHDR:
        return "PHDR";
    case ELFO_PT_TLS:
        return "TLS";
    case ELFO_PT_GNU_EH_FRAME:
        return "GNU_EH_FRAME";
    case ELFO_PT_GNU_STACK:
        return "GNU_STACK";
    case ELFO_PT_GNU_RELRO:
        return "GNU_RELRO";
    case ELFO_PT_GNU_PROPERTY:
        return "GNU_PROPERTY";
    default:
        if (p_type >= 0x60000000u && p_type <= 0x6FFFFFFFu) {
            return "OS_SPEC";
        }
        if (p_type >= 0x70000000u && p_type <= 0x7FFFFFFFu) {
            return "PROC_SPEC";
        }
        return "UNKNOWN";
    }
}

void elfo_pflags_str(uint32_t p_flags, char out[4]) {
    if (!out) {
        return;
    }
    out[0] = (p_flags & ELFO_PF_R) ? 'R' : '-';
    out[1] = (p_flags & ELFO_PF_W) ? 'W' : '-';
    out[2] = (p_flags & ELFO_PF_X) ? 'E' : '-';
    out[3] = '\0';
}

const char *elfo_shtype_str(uint32_t sh_type) {
    switch (sh_type) {
    case ELFO_SHT_NULL:          return "NULL";
    case ELFO_SHT_PROGBITS:      return "PROGBITS";
    case ELFO_SHT_SYMTAB:        return "SYMTAB";
    case ELFO_SHT_STRTAB:        return "STRTAB";
    case ELFO_SHT_RELA:          return "RELA";
    case ELFO_SHT_HASH:          return "HASH";
    case ELFO_SHT_DYNAMIC:       return "DYNAMIC";
    case ELFO_SHT_NOTE:          return "NOTE";
    case ELFO_SHT_NOBITS:        return "NOBITS";
    case ELFO_SHT_REL:           return "REL";
    case ELFO_SHT_SHLIB:         return "SHLIB";
    case ELFO_SHT_DYNSYM:        return "DYNSYM";
    case ELFO_SHT_INIT_ARRAY:    return "INIT_ARRAY";
    case ELFO_SHT_FINI_ARRAY:    return "FINI_ARRAY";
    case ELFO_SHT_PREINIT_ARRAY: return "PREINIT_ARRAY";
    case ELFO_SHT_GROUP:         return "GROUP";
    case ELFO_SHT_SYMTAB_SHNDX:  return "SYMTAB_SHNDX";
    case ELFO_SHT_GNU_HASH:      return "GNU_HASH";
    case ELFO_SHT_GNU_VERDEF:    return "VERDEF";
    case ELFO_SHT_GNU_VERNEED:   return "VERNEED";
    case ELFO_SHT_GNU_VERSYM:    return "VERSYM";
    case ELFO_SHT_X86_64_UNWIND: return "X86_64_UNWIND";
    default:
        if (sh_type >= 0x60000000u && sh_type <= 0x6FFFFFFFu) {
            return "OS_SPEC";
        }
        if (sh_type >= 0x70000000u && sh_type <= 0x7FFFFFFFu) {
            return "PROC_SPEC";
        }
        return "UNKNOWN";
    }
}

void elfo_shflags_str(uint64_t sh_flags, char out[8]) {
    if (!out) {
        return;
    }
    out[0] = (sh_flags & ELFO_SHF_WRITE)     ? 'W' : '-';
    out[1] = (sh_flags & ELFO_SHF_ALLOC)     ? 'A' : '-';
    out[2] = (sh_flags & ELFO_SHF_EXECINSTR) ? 'X' : '-';
    out[3] = (sh_flags & ELFO_SHF_MERGE)     ? 'M' : '-';
    out[4] = (sh_flags & ELFO_SHF_STRINGS)   ? 'S' : '-';
    out[5] = (sh_flags & ELFO_SHF_INFO_LINK) ? 'I' : '-';
    out[6] = (sh_flags & ELFO_SHF_TLS)       ? 'T' : '-';
    out[7] = '\0';
}
