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
    case ELFO_ERR_BAD_SYM:
        return "malformed symbol table";
    case ELFO_ERR_BAD_RELOC:
        return "malformed relocation table";
    case ELFO_ERR_BAD_ARCHIVE:
        return "malformed static archive";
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

const char *elfo_sym_bind_str(uint8_t bind) {
    switch (bind) {
    case ELFO_STB_LOCAL:  return "LOCAL";
    case ELFO_STB_GLOBAL: return "GLOBAL";
    case ELFO_STB_WEAK:   return "WEAK";
    default:
        if (bind >= ELFO_STB_LOOS && bind <= ELFO_STB_HIOS) {
            return "LOOS";
        }
        if (bind >= ELFO_STB_LOPROC && bind <= ELFO_STB_HIPROC) {
            return "LOPROC";
        }
        return "UNKNOWN";
    }
}

const char *elfo_sym_type_str(uint8_t type) {
    switch (type) {
    case ELFO_STT_NOTYPE:    return "NOTYPE";
    case ELFO_STT_OBJECT:    return "OBJECT";
    case ELFO_STT_FUNC:      return "FUNC";
    case ELFO_STT_SECTION:   return "SECTION";
    case ELFO_STT_FILE:      return "FILE";
    case ELFO_STT_COMMON:    return "COMMON";
    case ELFO_STT_TLS:       return "TLS";
    case ELFO_STT_GNU_IFUNC: return "GNU_IFUNC";
    default:
        if (type >= ELFO_STT_LOOS && type <= ELFO_STT_HIOS) {
            return "OS_SPEC";
        }
        if (type >= ELFO_STT_LOPROC && type <= ELFO_STT_HIPROC) {
            return "PROC_SPEC";
        }
        return "UNKNOWN";
    }
}

const char *elfo_sym_vis_str(uint8_t vis) {
    switch (vis) {
    case ELFO_STV_DEFAULT:   return "DEFAULT";
    case ELFO_STV_INTERNAL:  return "INTERNAL";
    case ELFO_STV_HIDDEN:    return "HIDDEN";
    case ELFO_STV_PROTECTED: return "PROTECTED";
    default:                 return "UNKNOWN";
    }
}

const char *elfo_x86_64_reloc_str(uint32_t r_type) {
    switch (r_type) {
    case ELFO_R_X86_64_NONE:          return "R_X86_64_NONE";
    case ELFO_R_X86_64_64:            return "R_X86_64_64";
    case ELFO_R_X86_64_PC32:          return "R_X86_64_PC32";
    case ELFO_R_X86_64_GOT32:         return "R_X86_64_GOT32";
    case ELFO_R_X86_64_PLT32:         return "R_X86_64_PLT32";
    case ELFO_R_X86_64_COPY:          return "R_X86_64_COPY";
    case ELFO_R_X86_64_GLOB_DAT:      return "R_X86_64_GLOB_DAT";
    case ELFO_R_X86_64_JUMP_SLOT:     return "R_X86_64_JUMP_SLOT";
    case ELFO_R_X86_64_RELATIVE:      return "R_X86_64_RELATIVE";
    case ELFO_R_X86_64_GOTPCREL:      return "R_X86_64_GOTPCREL";
    case ELFO_R_X86_64_32:            return "R_X86_64_32";
    case ELFO_R_X86_64_32S:           return "R_X86_64_32S";
    case ELFO_R_X86_64_16:            return "R_X86_64_16";
    case ELFO_R_X86_64_PC16:          return "R_X86_64_PC16";
    case ELFO_R_X86_64_8:             return "R_X86_64_8";
    case ELFO_R_X86_64_PC8:           return "R_X86_64_PC8";
    case ELFO_R_X86_64_DTPMOD64:      return "R_X86_64_DTPMOD64";
    case ELFO_R_X86_64_DTPOFF64:      return "R_X86_64_DTPOFF64";
    case ELFO_R_X86_64_TPOFF64:       return "R_X86_64_TPOFF64";
    case ELFO_R_X86_64_TLSGD:         return "R_X86_64_TLSGD";
    case ELFO_R_X86_64_TLSLD:         return "R_X86_64_TLSLD";
    case ELFO_R_X86_64_DTPOFF32:      return "R_X86_64_DTPOFF32";
    case ELFO_R_X86_64_GOTTPOFF:      return "R_X86_64_GOTTPOFF";
    case ELFO_R_X86_64_TPOFF32:       return "R_X86_64_TPOFF32";
    case ELFO_R_X86_64_PC64:          return "R_X86_64_PC64";
    case ELFO_R_X86_64_GOTOFF64:      return "R_X86_64_GOTOFF64";
    case ELFO_R_X86_64_GOTPC32:       return "R_X86_64_GOTPC32";
    case ELFO_R_X86_64_SIZE32:        return "R_X86_64_SIZE32";
    case ELFO_R_X86_64_SIZE64:        return "R_X86_64_SIZE64";
    case ELFO_R_X86_64_IRELATIVE:     return "R_X86_64_IRELATIVE";
    case ELFO_R_X86_64_GOTPCRELX:     return "R_X86_64_GOTPCRELX";
    case ELFO_R_X86_64_REX_GOTPCRELX: return "R_X86_64_REX_GOTPCRELX";
    default:
        if (r_type >= 0x70000000u) {
            return "R_X86_64_PROC";
        }
        return "R_X86_64_UNKNOWN";
    }
}

ElfoRelocClass elfo_x86_64_reloc_class(uint32_t r_type) {
    switch (r_type) {
    case ELFO_R_X86_64_NONE:
        return ELFO_RCLASS_NONE;
    case ELFO_R_X86_64_PC32:
    case ELFO_R_X86_64_PLT32:
    case ELFO_R_X86_64_PC16:
    case ELFO_R_X86_64_PC8:
    case ELFO_R_X86_64_PC64:
    case ELFO_R_X86_64_GOTPC32:
    case ELFO_R_X86_64_GOTOFF64:
        return ELFO_RCLASS_PCREL;
    case ELFO_R_X86_64_64:
    case ELFO_R_X86_64_32:
    case ELFO_R_X86_64_32S:
    case ELFO_R_X86_64_16:
    case ELFO_R_X86_64_8:
    case ELFO_R_X86_64_SIZE32:
    case ELFO_R_X86_64_SIZE64:
        return ELFO_RCLASS_ABS;
    case ELFO_R_X86_64_GOT32:
    case ELFO_R_X86_64_GOTPCREL:
    case ELFO_R_X86_64_GOTPCRELX:
    case ELFO_R_X86_64_REX_GOTPCRELX:
    case ELFO_R_X86_64_DTPMOD64:
    case ELFO_R_X86_64_DTPOFF64:
    case ELFO_R_X86_64_TPOFF64:
    case ELFO_R_X86_64_TLSGD:
    case ELFO_R_X86_64_TLSLD:
    case ELFO_R_X86_64_DTPOFF32:
    case ELFO_R_X86_64_GOTTPOFF:
    case ELFO_R_X86_64_TPOFF32:
        return ELFO_RCLASS_GOTTLS;
    default:
        return ELFO_RCLASS_OTHER;
    }
}

const char *elfo_reloc_class_str(ElfoRelocClass rclass) {
    switch (rclass) {
    case ELFO_RCLASS_NONE:   return "none";
    case ELFO_RCLASS_PCREL:  return "pc-relative";
    case ELFO_RCLASS_ABS:    return "absolute";
    case ELFO_RCLASS_GOTTLS: return "got-tls";
    case ELFO_RCLASS_OTHER:  return "other";
    default:                 return "unknown";
    }
}

const char *elfo_link_verdict_str(ElfoLinkVerdict verdict) {
    switch (verdict) {
    case ELFO_LINK_VERDICT_READY: return "READY";
    case ELFO_LINK_VERDICT_WARN:  return "WARN";
    case ELFO_LINK_VERDICT_FAIL:  return "FAIL";
    default:                      return "UNKNOWN";
    }
}

const char *elfo_link_severity_str(ElfoLinkSeverity sev) {
    switch (sev) {
    case ELFO_LINK_SEV_INFO:  return "INFO";
    case ELFO_LINK_SEV_WARN:  return "WARN";
    case ELFO_LINK_SEV_ERROR: return "ERROR";
    default:                  return "UNKNOWN";
    }
}

const char *elfo_link_input_kind_str(ElfoLinkInputKind kind) {
    switch (kind) {
    case ELFO_LINK_INPUT_OBJECT:  return "object";
    case ELFO_LINK_INPUT_ARCHIVE: return "archive";
    case ELFO_LINK_INPUT_UNKNOWN:
    default:                      return "invalid";
    }
}

const char *elfo_link_sym_class_str(ElfoLinkSymClass sym_class) {
    switch (sym_class) {
    case ELFO_LSYM_UNRESOLVED:      return "unresolved";
    case ELFO_LSYM_STRONG:          return "strong";
    case ELFO_LSYM_WEAK:            return "weak";
    case ELFO_LSYM_WEAK_OVERRIDDEN: return "weak-overridden";
    case ELFO_LSYM_COMMON:          return "common";
    case ELFO_LSYM_MULTI_COMMON:    return "multi-common";
    case ELFO_LSYM_MULTI_STRONG:    return "duplicate-strong";
    case ELFO_LSYM_WEAK_UNDEF:      return "weak-undef";
    default:                        return "unknown";
    }
}
