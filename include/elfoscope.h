#ifndef ELFOSCOPE_H
#define ELFOSCOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ELFOSCOPE_VERSION_STRING "0.2.0"

/* ELF64 layout constants (System V ABI / Linux x86-64) */
#define ELFO_EHDR64_SIZE         64u
#define ELFO_PHDR64_SIZE         56u
#define ELFO_SHDR64_SIZE         64u
#define ELFO_MAX_SANE_PHNUM      1024u
#define ELFO_MAX_SANE_SHNUM      4096u
#define ELFO_PN_XNUM             0xFFFFu

#define ELFO_SHN_UNDEF           0u
#define ELFO_SHN_LORESERVE       0xFF00u
#define ELFO_SHN_ABS             0xFFF1u
#define ELFO_SHN_COMMON          0xFFF2u
#define ELFO_SHN_XINDEX          0xFFFFu

#define ELFO_EI_NIDENT           16u
#define ELFO_ELFCLASSNONE        0u
#define ELFO_ELFCLASS32          1u
#define ELFO_ELFCLASS64          2u

#define ELFO_ELFDATANONE         0u
#define ELFO_ELFDATA2LSB         1u
#define ELFO_ELFDATA2MSB         2u

#define ELFO_EV_CURRENT          1u

/* e_type */
#define ELFO_ET_NONE             0u
#define ELFO_ET_REL              1u
#define ELFO_ET_EXEC             2u
#define ELFO_ET_DYN              3u
#define ELFO_ET_CORE             4u

/* e_machine */
#define ELFO_EM_X86_64           62u

/* p_type */
#define ELFO_PT_NULL             0u
#define ELFO_PT_LOAD             1u
#define ELFO_PT_DYNAMIC          2u
#define ELFO_PT_INTERP           3u
#define ELFO_PT_NOTE             4u
#define ELFO_PT_SHLIB            5u
#define ELFO_PT_PHDR             6u
#define ELFO_PT_TLS              7u
#define ELFO_PT_GNU_EH_FRAME     0x6474e550u
#define ELFO_PT_GNU_STACK        0x6474e551u
#define ELFO_PT_GNU_RELRO        0x6474e552u
#define ELFO_PT_GNU_PROPERTY     0x6474e553u

/* p_flags */
#define ELFO_PF_X                0x1u
#define ELFO_PF_W                0x2u
#define ELFO_PF_R                0x4u

/* sh_type */
#define ELFO_SHT_NULL            0u
#define ELFO_SHT_PROGBITS        1u
#define ELFO_SHT_SYMTAB          2u
#define ELFO_SHT_STRTAB          3u
#define ELFO_SHT_RELA            4u
#define ELFO_SHT_HASH            5u
#define ELFO_SHT_DYNAMIC         6u
#define ELFO_SHT_NOTE            7u
#define ELFO_SHT_NOBITS          8u
#define ELFO_SHT_REL             9u
#define ELFO_SHT_SHLIB           10u
#define ELFO_SHT_DYNSYM          11u
#define ELFO_SHT_INIT_ARRAY      14u
#define ELFO_SHT_FINI_ARRAY      15u
#define ELFO_SHT_PREINIT_ARRAY   16u
#define ELFO_SHT_GROUP           17u
#define ELFO_SHT_SYMTAB_SHNDX    18u
#define ELFO_SHT_GNU_HASH        0x6ffffff6u
#define ELFO_SHT_GNU_VERDEF      0x6ffffffdu
#define ELFO_SHT_GNU_VERNEED     0x6ffffffeu
#define ELFO_SHT_GNU_VERSYM      0x6fffffffu
#define ELFO_SHT_X86_64_UNWIND   0x70000001u

/* sh_flags */
#define ELFO_SHF_WRITE           0x1ULL
#define ELFO_SHF_ALLOC           0x2ULL
#define ELFO_SHF_EXECINSTR       0x4ULL
#define ELFO_SHF_MERGE           0x10ULL
#define ELFO_SHF_STRINGS         0x20ULL
#define ELFO_SHF_INFO_LINK       0x40ULL
#define ELFO_SHF_LINK_ORDER      0x80ULL
#define ELFO_SHF_GROUP           0x200ULL
#define ELFO_SHF_TLS             0x400ULL

typedef enum {
    ELFO_OK = 0,
    ELFO_ERR_INVALID_ARG = -1,
    ELFO_ERR_IO = -2,
    ELFO_ERR_FILE_TOO_LARGE = -3,
    ELFO_ERR_TRUNCATED = -4,
    ELFO_ERR_BAD_MAGIC = -5,
    ELFO_ERR_UNSUPPORTED_CLASS = -6,
    ELFO_ERR_UNSUPPORTED_ENDIAN = -7,
    ELFO_ERR_BAD_VERSION = -8,
    ELFO_ERR_UNSUPPORTED_MACHINE = -9,
    ELFO_ERR_BAD_HEADER = -10,
    ELFO_ERR_OVERFLOW = -11,
    ELFO_ERR_OUT_OF_BOUNDS = -12,
    ELFO_ERR_BAD_PHDR = -13,
    ELFO_ERR_CAPACITY = -14,
    ELFO_ERR_BAD_SHDR = -15
} ElfoStatus;

typedef enum {
    ELFO_SEV_INFO = 0,
    ELFO_SEV_WARN = 1,
    ELFO_SEV_ERROR = 2,
    ELFO_SEV_SECURITY = 3
} ElfoSeverity;

typedef struct {
    const uint8_t *data;
    size_t         size;
} ElfoBuffer;

typedef struct {
    uint8_t  ei_magic[4];
    uint8_t  ei_class;
    uint8_t  ei_data;
    uint8_t  ei_version;
    uint8_t  ei_osabi;
    uint8_t  ei_abiversion;
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} ElfoHeader;

typedef struct {
    uint32_t index;
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} ElfoPhdr;

typedef struct {
    uint32_t load_count;
    uint32_t wx_count;
    uint32_t exec_count;
    uint32_t overlap_va_count;
    uint32_t overlap_file_count;
    uint64_t min_vaddr;
    uint64_t max_vaddr;
    bool     has_load_bounds;
    bool     has_interp;
    bool     has_dynamic;
    bool     has_gnu_stack;
    bool     gnu_stack_exec;
    bool     has_gnu_relro;
    bool     entry_in_exec_load;
} ElfoProgramSummary;

typedef struct {
    uint32_t index;
    uint32_t sh_name;
    char     name[64];
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} ElfoShdr;

typedef struct {
    uint32_t total_count;
    uint32_t effective_shnum;
    uint32_t effective_shstrndx;
    bool     extended_shnum;
    bool     extended_shstrndx;
    uint32_t progbits_count;
    uint32_t nobits_count;
    uint32_t symtab_count;
    uint32_t dynsym_count;
    uint32_t strtab_count;
    uint32_t rela_count;
    uint32_t rel_count;
    uint32_t alloc_wx_count;
    uint32_t file_overlap_count;
    uint32_t va_overlap_count;
    bool     has_shstrtab;
    bool     has_symtab;
    bool     has_dynsym;
    bool     has_text;
    bool     has_data;
    bool     has_rodata;
    bool     has_bss;
} ElfoSectionSummary;

typedef struct {
    ElfoSeverity severity;
    ElfoStatus   status;
    int32_t      segment_index; /* -1 when not tied to a specific program header */
    uint64_t     offset;
    char         code[32];
    char         message[160];
} ElfoFinding;

typedef struct {
    ElfoFinding *items;
    size_t       capacity;
    size_t       count;
    size_t       dropped;
    size_t       warn_count;
    size_t       error_count;
    size_t       security_count;
} ElfoFindingList;

/* Safe bounded reader & overflow-checked arithmetic (elf_reader.c) */
ElfoStatus elfo_buf_init(ElfoBuffer *buf, const uint8_t *data, size_t size);
bool       elfo_checked_add_u64(uint64_t a, uint64_t b, uint64_t *out);
bool       elfo_checked_mul_u64(uint64_t a, uint64_t b, uint64_t *out);
bool       elfo_range_in_bounds(size_t buf_size, uint64_t offset, uint64_t len);
bool       elfo_read_u8(const ElfoBuffer *buf, uint64_t offset, uint8_t *out);
bool       elfo_read_u16_le(const ElfoBuffer *buf, uint64_t offset, uint16_t *out);
bool       elfo_read_u32_le(const ElfoBuffer *buf, uint64_t offset, uint32_t *out);
bool       elfo_read_u64_le(const ElfoBuffer *buf, uint64_t offset, uint64_t *out);
ElfoStatus elfo_file_read_bounded(const char *path,
                                  uint8_t *out_buf,
                                  size_t capacity,
                                  size_t *out_size,
                                  uint64_t *out_file_size);
ElfoStatus elfo_file_query_size(const char *path, uint64_t *out_file_size);

/* Diagnostics helpers (elf_error.c) */
void        elfo_findings_init(ElfoFindingList *list, ElfoFinding *storage, size_t capacity);
void        elfo_finding_push(ElfoFindingList *list,
                              ElfoSeverity severity,
                              ElfoStatus status,
                              int32_t segment_index,
                              uint64_t offset,
                              const char *code,
                              const char *message);
const char *elfo_status_str(ElfoStatus status);
const char *elfo_severity_str(ElfoSeverity severity);
const char *elfo_class_str(uint8_t ei_class);
const char *elfo_data_str(uint8_t ei_data);
const char *elfo_osabi_str(uint8_t ei_osabi);
const char *elfo_type_str(uint16_t e_type);
const char *elfo_machine_str(uint16_t e_machine);
const char *elfo_ptype_str(uint32_t p_type);
void        elfo_pflags_str(uint32_t p_flags, char out[4]);
const char *elfo_shtype_str(uint32_t sh_type);
void        elfo_shflags_str(uint64_t sh_flags, char out[8]);

/* ELF64 header parser (elf_header.c) */
ElfoStatus elfo_parse_header(const ElfoBuffer *buf,
                             ElfoHeader *out_hdr,
                             ElfoFindingList *findings);

/* ELF64 program header parser (elf_program.c) */
ElfoStatus elfo_parse_program_headers(const ElfoBuffer *buf,
                                      const ElfoHeader *hdr,
                                      ElfoPhdr *out_phdrs,
                                      size_t phdr_capacity,
                                      size_t *out_count,
                                      ElfoFindingList *findings);

/* Full structural & security validation (elf_validate.c) */
ElfoStatus elfo_validate_program_headers(const ElfoBuffer *buf,
                                         const ElfoHeader *hdr,
                                         const ElfoPhdr *phdrs,
                                         size_t phdr_count,
                                         ElfoProgramSummary *out_summary,
                                         ElfoFindingList *findings);

ElfoStatus elfo_inspect_buffer(const ElfoBuffer *buf,
                               ElfoHeader *out_hdr,
                               ElfoPhdr *out_phdrs,
                               size_t phdr_capacity,
                               size_t *out_phdr_count,
                               ElfoProgramSummary *out_summary,
                               ElfoFindingList *findings);

/* ELF64 section header table, string tables & section validation (elf_section.c) */
ElfoStatus elfo_read_string_table_entry(const ElfoBuffer *buf,
                                        uint64_t strtab_offset,
                                        uint64_t strtab_size,
                                        uint32_t str_offset,
                                        char *out,
                                        size_t out_cap,
                                        bool *out_unterminated);

ElfoStatus elfo_parse_section_headers(const ElfoBuffer *buf,
                                      const ElfoHeader *hdr,
                                      ElfoShdr *out_shdrs,
                                      size_t shdr_capacity,
                                      size_t *out_count,
                                      uint32_t *out_effective_shstrndx,
                                      bool *out_extended_shnum,
                                      bool *out_extended_shstrndx,
                                      ElfoFindingList *findings);

ElfoStatus elfo_validate_section_headers(const ElfoBuffer *buf,
                                         const ElfoHeader *hdr,
                                         const ElfoShdr *shdrs,
                                         size_t shdr_count,
                                         uint32_t effective_shstrndx,
                                         bool extended_shnum,
                                         bool extended_shstrndx,
                                         ElfoSectionSummary *out_summary,
                                         ElfoFindingList *findings);

ElfoStatus elfo_inspect_full(const ElfoBuffer *buf,
                             ElfoHeader *out_hdr,
                             ElfoPhdr *out_phdrs,
                             size_t phdr_capacity,
                             size_t *out_phdr_count,
                             ElfoProgramSummary *out_summary,
                             ElfoShdr *out_shdrs,
                             size_t shdr_capacity,
                             size_t *out_shdr_count,
                             ElfoSectionSummary *out_sec_summary,
                             ElfoFindingList *findings);

#ifdef __cplusplus
}
#endif

#endif /* ELFOSCOPE_H */
