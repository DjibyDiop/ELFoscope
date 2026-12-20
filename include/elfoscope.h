#ifndef ELFOSCOPE_H
#define ELFOSCOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ELFOSCOPE_VERSION_STRING "0.5.0"

/* ELF64 layout constants (System V ABI / Linux x86-64) */
#define ELFO_EHDR64_SIZE         64u
#define ELFO_PHDR64_SIZE         56u
#define ELFO_SHDR64_SIZE         64u
#define ELFO_SYM64_SIZE          24u
#define ELFO_REL64_SIZE          16u
#define ELFO_RELA64_SIZE         24u
#define ELFO_MAX_SANE_PHNUM      1024u
#define ELFO_MAX_SANE_SHNUM      4096u
#define ELFO_MAX_SANE_SYMS       16384u
#define ELFO_MAX_SANE_RELOCS     16384u
#define ELFO_PN_XNUM             0xFFFFu
#define ELFO_STN_UNDEF           0u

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

/* Symbol binding (st_info >> 4) */
#define ELFO_STB_LOCAL           0u
#define ELFO_STB_GLOBAL          1u
#define ELFO_STB_WEAK            2u
#define ELFO_STB_LOOS            10u
#define ELFO_STB_GNU_UNIQUE      10u
#define ELFO_STB_HIOS            12u
#define ELFO_STB_LOPROC          13u
#define ELFO_STB_HIPROC          15u

/* Symbol type (st_info & 0xf) */
#define ELFO_STT_NOTYPE          0u
#define ELFO_STT_OBJECT          1u
#define ELFO_STT_FUNC            2u
#define ELFO_STT_SECTION         3u
#define ELFO_STT_FILE            4u
#define ELFO_STT_COMMON          5u
#define ELFO_STT_TLS             6u
#define ELFO_STT_LOOS            10u
#define ELFO_STT_GNU_IFUNC       10u
#define ELFO_STT_HIOS            12u
#define ELFO_STT_LOPROC          13u
#define ELFO_STT_HIPROC          15u

/* Symbol visibility (st_other & 0x3) */
#define ELFO_STV_DEFAULT         0u
#define ELFO_STV_INTERNAL        1u
#define ELFO_STV_HIDDEN          2u
#define ELFO_STV_PROTECTED       3u

/* x86-64 relocation types (r_info & 0xffffffff) */
#define ELFO_R_X86_64_NONE           0u
#define ELFO_R_X86_64_64             1u
#define ELFO_R_X86_64_PC32           2u
#define ELFO_R_X86_64_GOT32          3u
#define ELFO_R_X86_64_PLT32          4u
#define ELFO_R_X86_64_COPY           5u
#define ELFO_R_X86_64_GLOB_DAT       6u
#define ELFO_R_X86_64_JUMP_SLOT      7u
#define ELFO_R_X86_64_RELATIVE       8u
#define ELFO_R_X86_64_GOTPCREL       9u
#define ELFO_R_X86_64_32             10u
#define ELFO_R_X86_64_32S            11u
#define ELFO_R_X86_64_16             12u
#define ELFO_R_X86_64_PC16           13u
#define ELFO_R_X86_64_8              14u
#define ELFO_R_X86_64_PC8            15u
#define ELFO_R_X86_64_DTPMOD64       16u
#define ELFO_R_X86_64_DTPOFF64       17u
#define ELFO_R_X86_64_TPOFF64        18u
#define ELFO_R_X86_64_TLSGD          19u
#define ELFO_R_X86_64_TLSLD          20u
#define ELFO_R_X86_64_DTPOFF32       21u
#define ELFO_R_X86_64_GOTTPOFF       22u
#define ELFO_R_X86_64_TPOFF32        23u
#define ELFO_R_X86_64_PC64           24u
#define ELFO_R_X86_64_GOTOFF64       25u
#define ELFO_R_X86_64_GOTPC32        26u
#define ELFO_R_X86_64_SIZE32         32u
#define ELFO_R_X86_64_SIZE64         33u
#define ELFO_R_X86_64_IRELATIVE      37u
#define ELFO_R_X86_64_GOTPCRELX      41u
#define ELFO_R_X86_64_REX_GOTPCRELX  42u

/* Dynamic section tags & flags (Elf64_Dyn) */
#define ELFO_DT_NULL                 0LL
#define ELFO_DT_TEXTREL              22LL
#define ELFO_DT_BIND_NOW             24LL
#define ELFO_DT_FLAGS                30LL
#define ELFO_DT_FLAGS_1              0x6ffffffbLL

#define ELFO_DF_TEXTREL              0x00000004ULL
#define ELFO_DF_BIND_NOW             0x00000008ULL
#define ELFO_DF_1_NOW                0x00000001ULL
#define ELFO_DF_1_PIE                0x08000000ULL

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
    ELFO_ERR_BAD_SHDR = -15,
    ELFO_ERR_BAD_SYM = -16,
    ELFO_ERR_BAD_RELOC = -17,
    ELFO_ERR_BAD_ARCHIVE = -18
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
    uint32_t index;
    uint32_t section_index;
    uint32_t st_name;
    char     name[96];
    uint8_t  st_info;
    uint8_t  bind;
    uint8_t  type;
    uint8_t  st_other;
    uint8_t  visibility;
    uint16_t st_shndx;
    uint32_t resolved_shndx;
    uint64_t st_value;
    uint64_t st_size;
    bool     is_defined;
    bool     is_undef;
    bool     is_common;
    bool     is_abs;
    bool     is_local;
    bool     is_global;
    bool     is_weak;
    bool     is_dynamic;
    bool     uses_xindex;
} ElfoSym;

typedef struct {
    uint32_t index;
    uint32_t section_index;
    uint32_t target_shndx;
    uint32_t symtab_shndx;
    bool     is_rela;
    uint64_t r_offset;
    uint64_t r_info;
    uint32_t sym_idx;
    uint32_t r_type;
    int64_t  r_addend;
    char     sym_name[96];
    bool     sym_resolved;
    char     section_name[64];
    char     target_name[64];
} ElfoReloc;

typedef struct {
    uint32_t symtab_count;
    uint32_t dynsym_count;
    uint32_t defined_count;
    uint32_t undef_count;
    uint32_t local_count;
    uint32_t global_count;
    uint32_t weak_count;
    uint32_t common_count;
    uint32_t abs_count;
    uint32_t rela_count;
    uint32_t rel_count;
    uint32_t unresolved_reloc_count;
} ElfoSymbolSummary;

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
const char *elfo_sym_bind_str(uint8_t bind);
const char *elfo_sym_type_str(uint8_t type);
const char *elfo_sym_vis_str(uint8_t vis);
const char *elfo_x86_64_reloc_str(uint32_t r_type);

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

/* ELF64 symbol tables & x86-64 relocations (elf_symbol.c) */
ElfoStatus elfo_parse_symbols(const ElfoBuffer *buf,
                              const ElfoHeader *hdr,
                              const ElfoShdr *shdrs,
                              size_t shdr_count,
                              ElfoSym *out_syms,
                              size_t sym_capacity,
                              size_t *out_sym_count,
                              ElfoSymbolSummary *out_summary,
                              ElfoFindingList *findings);

ElfoStatus elfo_parse_relocations(const ElfoBuffer *buf,
                                  const ElfoHeader *hdr,
                                  const ElfoShdr *shdrs,
                                  size_t shdr_count,
                                  const ElfoSym *syms,
                                  size_t sym_count,
                                  ElfoReloc *out_relocs,
                                  size_t reloc_capacity,
                                  size_t *out_reloc_count,
                                  ElfoSymbolSummary *io_summary,
                                  ElfoFindingList *findings);

ElfoStatus elfo_inspect_complete(const ElfoBuffer *buf,
                                 ElfoHeader *out_hdr,
                                 ElfoPhdr *out_phdrs,
                                 size_t phdr_capacity,
                                 size_t *out_phdr_count,
                                 ElfoProgramSummary *out_summary,
                                 ElfoShdr *out_shdrs,
                                 size_t shdr_capacity,
                                 size_t *out_shdr_count,
                                 ElfoSectionSummary *out_sec_summary,
                                 ElfoSym *out_syms,
                                 size_t sym_capacity,
                                 size_t *out_sym_count,
                                 ElfoReloc *out_relocs,
                                 size_t reloc_capacity,
                                 size_t *out_reloc_count,
                                 ElfoSymbolSummary *out_sym_summary,
                                 ElfoFindingList *findings);

/* Security Audit Engine (elf_audit.c) */
#define ELFO_AUDIT_MAX_DISABLED_RULES 32u
#define ELFO_AUDIT_CAT_MASK_ALL       0x1Fu

typedef enum {
    ELFO_AUDIT_SEV_INFO = 0,
    ELFO_AUDIT_SEV_LOW = 1,
    ELFO_AUDIT_SEV_MED = 2,
    ELFO_AUDIT_SEV_HIGH = 3,
    ELFO_AUDIT_SEV_CRIT = 4
} ElfoAuditSeverity;

typedef enum {
    ELFO_AUDIT_CAT_SEGMENT = 0,
    ELFO_AUDIT_CAT_SECTION = 1,
    ELFO_AUDIT_CAT_SYMBOL = 2,
    ELFO_AUDIT_CAT_RELOC = 3,
    ELFO_AUDIT_CAT_HEADER = 4
} ElfoAuditCategory;

typedef enum {
    ELFO_AUDIT_VERDICT_PASS = 0,
    ELFO_AUDIT_VERDICT_WARN = 1,
    ELFO_AUDIT_VERDICT_FAIL = 2
} ElfoAuditVerdict;

typedef enum {
    ELFO_AUDIT_OBJ_NONE = 0,
    ELFO_AUDIT_OBJ_HEADER = 1,
    ELFO_AUDIT_OBJ_SEGMENT = 2,
    ELFO_AUDIT_OBJ_SECTION = 3,
    ELFO_AUDIT_OBJ_SYMBOL = 4,
    ELFO_AUDIT_OBJ_RELOC = 5
} ElfoAuditObjectKind;

typedef struct {
    ElfoAuditSeverity min_severity;
    ElfoAuditSeverity fail_threshold;
    uint32_t          category_mask;
    char              disabled_rules[ELFO_AUDIT_MAX_DISABLED_RULES][32];
    size_t            disabled_count;
} ElfoAuditConfig;

typedef struct {
    char                rule_id[32];
    ElfoAuditCategory   category;
    ElfoAuditSeverity   severity;
    ElfoAuditObjectKind object_kind;
    int32_t             object_index;
    int32_t             related_index;
    uint64_t            offset;
    char                title[64];
    char                message[160];
    char                remediation[160];
} ElfoAuditFinding;

typedef struct {
    ElfoAuditFinding *items;
    size_t            capacity;
    size_t            count;
    size_t            dropped;
    size_t            suppressed_count;
    size_t            counts[5];
    size_t            cat_counts[5];
    uint32_t          risk_score;
    ElfoAuditVerdict  verdict;
    bool              has_dynamic;
    bool              is_pie_or_dyn;
    bool              has_gnu_stack;
    bool              gnu_stack_exec;
    bool              has_gnu_relro;
    bool              has_bind_now;
    bool              has_textrel;
    bool              has_nx_note_stack;
} ElfoAuditReport;

typedef struct {
    const ElfoBuffer         *buf;
    const ElfoHeader         *hdr;
    bool                      header_decoded;
    const ElfoPhdr           *phdrs;
    size_t                    phdr_count;
    const ElfoProgramSummary *prog_summary;
    const ElfoShdr           *shdrs;
    size_t                    shdr_count;
    const ElfoSectionSummary *sec_summary;
    const ElfoSym            *syms;
    size_t                    sym_count;
    const ElfoReloc          *relocs;
    size_t                    reloc_count;
    const ElfoSymbolSummary  *sym_summary;
    const ElfoFindingList    *parse_findings;
    ElfoStatus                parse_status;
} ElfoAuditInput;

void        elfo_audit_config_init(ElfoAuditConfig *cfg);
bool        elfo_audit_config_disable_rule(ElfoAuditConfig *cfg, const char *rule_id);
bool        elfo_audit_parse_severity(const char *str, ElfoAuditSeverity *out_sev);
const char *elfo_audit_severity_str(ElfoAuditSeverity sev);
const char *elfo_audit_category_str(ElfoAuditCategory cat);
const char *elfo_audit_verdict_str(ElfoAuditVerdict verdict);
const char *elfo_audit_object_kind_str(ElfoAuditObjectKind kind);

ElfoStatus  elfo_run_security_audit(const ElfoAuditInput *input,
                                    const ElfoAuditConfig *cfg,
                                    ElfoAuditReport *out_report,
                                    ElfoAuditFinding *storage,
                                    size_t storage_capacity);

/* Linker Intelligence Engine (elf_link.c) */
#define ELFO_LINK_MAX_INPUTS       32u
#define ELFO_LINK_MAX_OBJECTS      64u
#define ELFO_LINK_MAX_SYMBOLS      512u
#define ELFO_LINK_MAX_EDGES        512u
#define ELFO_LINK_MAX_CYCLES       32u
#define ELFO_LINK_MAX_RELOC_NOTES  128u

typedef enum {
    ELFO_LINK_INPUT_UNKNOWN = 0,
    ELFO_LINK_INPUT_OBJECT  = 1,
    ELFO_LINK_INPUT_ARCHIVE = 2
} ElfoLinkInputKind;

typedef enum {
    ELFO_LSYM_UNRESOLVED      = 0,
    ELFO_LSYM_STRONG          = 1,
    ELFO_LSYM_WEAK            = 2,
    ELFO_LSYM_WEAK_OVERRIDDEN = 3,
    ELFO_LSYM_COMMON          = 4,
    ELFO_LSYM_MULTI_COMMON    = 5,
    ELFO_LSYM_MULTI_STRONG    = 6,
    ELFO_LSYM_WEAK_UNDEF      = 7
} ElfoLinkSymClass;

typedef enum {
    ELFO_RCLASS_NONE   = 0,
    ELFO_RCLASS_PCREL  = 1,
    ELFO_RCLASS_ABS    = 2,
    ELFO_RCLASS_GOTTLS = 3,
    ELFO_RCLASS_OTHER  = 4
} ElfoRelocClass;

typedef enum {
    ELFO_LINK_SEV_INFO  = 0,
    ELFO_LINK_SEV_WARN  = 1,
    ELFO_LINK_SEV_ERROR = 2
} ElfoLinkSeverity;

typedef enum {
    ELFO_LINK_VERDICT_READY = 0,
    ELFO_LINK_VERDICT_WARN  = 1,
    ELFO_LINK_VERDICT_FAIL  = 2
} ElfoLinkVerdict;

typedef struct {
    const char *path;
    ElfoBuffer  buf;
} ElfoLinkInput;

typedef struct {
    char entry_symbol[96];
    bool check_entry;
    bool strict;
} ElfoLinkConfig;

typedef struct {
    uint32_t          index;
    ElfoLinkInputKind kind;
    char              path[128];
    uint32_t          member_count;
    uint32_t          needed_member_count;
    uint32_t          unused_member_count;
    bool              valid;
} ElfoLinkInputInfo;

typedef struct {
    uint32_t obj_index;
    uint32_t input_index;
    bool     from_archive;
    bool     archive_needed;
    bool     single_pass_extracted;
    bool     valid_elf;
    bool     has_note_gnu_stack;
    bool     exec_gnu_stack;
    char     input_name[96];
    char     member_name[96];
    char     display_name[128];
    uint64_t member_offset;
    uint64_t member_size;
    uint32_t defined_count;
    uint32_t undef_count;
    uint32_t common_count;
    uint32_t reloc_count;
} ElfoLinkObject;

typedef struct {
    char             name[96];
    ElfoLinkSymClass sym_class;
    int32_t          provider_obj;
    uint32_t         provider_sym_idx;
    uint8_t          provider_bind;
    uint8_t          provider_type;
    uint8_t          provider_vis;
    uint16_t         provider_shndx;
    uint64_t         provider_size;
    uint64_t         provider_align;
    uint32_t         strong_def_count;
    uint32_t         weak_def_count;
    uint32_t         common_def_count;
    uint32_t         undef_ref_count;
    uint32_t         weak_undef_ref_count;
    uint32_t         reloc_ref_count;
    int32_t          def_objs[4];
    size_t           def_obj_count;
    int32_t          ref_objs[4];
    size_t           ref_obj_count;
} ElfoLinkSymbol;

typedef struct {
    uint32_t consumer_obj;
    uint32_t provider_obj;
    char     symbol[96];
    bool     crosses_archive;
    bool     order_inversion;
    uint32_t reloc_count;
} ElfoLinkEdge;

typedef struct {
    uint32_t obj_indices[16];
    size_t   length;
    bool     crosses_archive_boundary;
} ElfoLinkCycle;

typedef struct {
    uint32_t total_relocs;
    uint32_t pc_rel_count;
    uint32_t abs_count;
    uint32_t got_tls_count;
    uint32_t other_count;
    uint32_t undef_reloc_count;
    uint32_t non_pic_reloc_count;
    uint32_t textrel_risk_count;
    uint32_t oob_reloc_count;
    uint32_t unaligned_reloc_count;
    uint32_t signed32_risk_count;
} ElfoLinkRelocStats;

typedef struct {
    uint32_t obj_index;
    uint32_t reloc_index;
    uint32_t r_type;
    uint64_t r_offset;
    int64_t  r_addend;
    char     section_name[64];
    char     target_name[64];
    char     sym_name[96];
    char     kind[32];
    char     detail[160];
} ElfoLinkRelocNote;

typedef struct {
    ElfoLinkInputInfo  inputs[ELFO_LINK_MAX_INPUTS];
    size_t             input_count;
    ElfoLinkObject     objects[ELFO_LINK_MAX_OBJECTS];
    size_t             object_count;
    ElfoLinkSymbol     symbols[ELFO_LINK_MAX_SYMBOLS];
    size_t             symbol_count;
    ElfoLinkEdge       edges[ELFO_LINK_MAX_EDGES];
    size_t             edge_count;
    ElfoLinkCycle      cycles[ELFO_LINK_MAX_CYCLES];
    size_t             cycle_count;
    uint32_t           topo_order[ELFO_LINK_MAX_OBJECTS];
    size_t             topo_count;
    bool               topo_has_cycle;
    uint32_t           recommended_input_order[ELFO_LINK_MAX_INPUTS];
    size_t             recommended_input_count;
    ElfoLinkRelocStats reloc_stats;
    ElfoLinkRelocNote  reloc_notes[ELFO_LINK_MAX_RELOC_NOTES];
    size_t             reloc_note_count;
    bool               truncated;
} ElfoLinkGraph;

typedef struct {
    ElfoLinkSeverity severity;
    ElfoStatus       status;
    char             code[32];
    char             symbol[96];
    char             consumer[128];
    char             provider[128];
    char             reloc_ctx[96];
    char             message[192];
    char             hint[192];
} ElfoLinkDiagnostic;

typedef struct {
    ElfoLinkDiagnostic *items;
    size_t              capacity;
    size_t              count;
    size_t              dropped;
    size_t              info_count;
    size_t              warn_count;
    size_t              error_count;
    ElfoLinkVerdict     verdict;
    bool                entry_checked;
    bool                entry_found;
    int32_t             entry_obj_index;
    char                entry_symbol[96];
    uint32_t            total_inputs;
    uint32_t            total_objects;
    uint32_t            archive_count;
    uint32_t            archive_members_total;
    uint32_t            archive_members_needed;
    uint32_t            archive_members_unused;
    uint32_t            strong_resolved_count;
    uint32_t            weak_resolved_count;
    uint32_t            weak_overridden_count;
    uint32_t            common_symbol_count;
    uint32_t            multi_common_count;
    uint32_t            duplicate_strong_count;
    uint32_t            unresolved_symbol_count;
    uint32_t            weak_undef_count;
    uint32_t            edge_count;
    uint32_t            cycle_count;
    uint32_t            archive_order_issues;
    ElfoLinkRelocStats  reloc_stats;
} ElfoLinkReport;

void           elfo_link_config_init(ElfoLinkConfig *cfg);
ElfoStatus     elfo_link_analyze(const ElfoLinkInput *inputs,
                                 size_t input_count,
                                 const ElfoLinkConfig *cfg,
                                 ElfoLinkGraph *out_graph,
                                 ElfoLinkReport *out_report,
                                 ElfoLinkDiagnostic *diag_storage,
                                 size_t diag_capacity);
ElfoRelocClass elfo_x86_64_reloc_class(uint32_t r_type);
const char    *elfo_reloc_class_str(ElfoRelocClass rclass);
const char    *elfo_link_verdict_str(ElfoLinkVerdict verdict);
const char    *elfo_link_severity_str(ElfoLinkSeverity sev);
const char    *elfo_link_input_kind_str(ElfoLinkInputKind kind);
const char    *elfo_link_sym_class_str(ElfoLinkSymClass sym_class);

#ifdef __cplusplus
}
#endif

#endif /* ELFOSCOPE_H */
