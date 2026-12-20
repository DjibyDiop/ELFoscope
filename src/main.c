#include "elfoscope.h"
#include "elfo_tui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ELFO_CLI_MAX_FILE_BYTES (64ULL * 1024ULL * 1024ULL)
#define ELFO_CLI_MAX_PHDRS      ELFO_MAX_SANE_PHNUM
#define ELFO_CLI_MAX_SHDRS      ELFO_MAX_SANE_SHNUM
#define ELFO_CLI_MAX_SYMS       ELFO_MAX_SANE_SYMS
#define ELFO_CLI_MAX_RELOCS     ELFO_MAX_SANE_RELOCS
#define ELFO_CLI_MAX_FINDINGS   256u
#define ELFO_CLI_MAX_AUDIT      256u

typedef enum {
    CMD_INSPECT = 0,
    CMD_VALIDATE = 1,
    CMD_TUI = 2,
    CMD_AUDIT = 3,
    CMD_LINK = 4
} CliCommand;

static void print_usage(FILE *out) {
    fprintf(out,
            "ELFoscope %s — Understand every ELF binary.\n"
            "\n"
            "Usage:\n"
            "  elfoscope inspect [--json] [--audit] [audit-opts] <file>\n"
            "  elfoscope validate [--json] [--audit] [audit-opts] <file>\n"
            "  elfoscope audit [--json] [audit-opts] <file>\n"
            "  elfoscope link <input1.o|lib1.a> [input2.o|lib2.a ...] [--entry <sym>] [--json] [--strict]\n"
            "  elfoscope tui [--text] [<file>]\n"
            "  elfoscope --help | --version\n"
            "\n"
            "Audit options:\n"
            "  --min-severity <info|low|med|high|crit>  Minimum finding severity\n"
            "  --disable-rule <ID>                      Disable a specific rule ID\n"
            "  --strict                                 Exit 1 on any LOW+ finding (or >= min-severity)\n"
            "  --fail-on <info|low|med|high|crit>       Explicit failure threshold\n"
            "\n"
            "Link options:\n"
            "  --entry <sym>                            Expected entry symbol (default: _start)\n"
            "  --strict                                 Treat linker warnings as failures (exit 1)\n"
            "  --json                                   Emit structured JSON linker report\n"
            "\n"
            "Scope (v0.5):\n"
            "  ELF64 little-endian x86-64 inspection, security audit, and multi-object/archive linker intelligence.\n"
            "  Never loads or executes inspected binaries.\n",
            ELFOSCOPE_VERSION_STRING);
}

static void print_json_escaped(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':
                fputs("\\\"", out);
                break;
            case '\\':
                fputs("\\\\", out);
                break;
            case '\b':
                fputs("\\b", out);
                break;
            case '\f':
                fputs("\\f", out);
                break;
            case '\n':
                fputs("\\n", out);
                break;
            case '\r':
                fputs("\\r", out);
                break;
            case '\t':
                fputs("\\t", out);
                break;
            default:
                if (*p < 0x20u) {
                    fprintf(out, "\\u%04x", *p);
                } else {
                    fputc((int)*p, out);
                }
                break;
            }
        }
    }
    fputc('"', out);
}

static void render_audit_json_body(FILE *out,
                                   const char *indent,
                                   const ElfoAuditConfig *cfg,
                                   const ElfoAuditReport *rep) {
    const char *relro_str = !rep->has_dynamic ? "none" :
                            (rep->has_gnu_relro && rep->has_bind_now) ? "full" :
                            (rep->has_gnu_relro) ? "partial" : "none";

    fprintf(out, "%s\"verdict\": \"%s\",\n", indent, elfo_audit_verdict_str(rep->verdict));
    fprintf(out, "%s\"risk_score\": %u,\n", indent, rep->risk_score);
    fprintf(out, "%s\"min_severity\": \"%s\",\n", indent, elfo_audit_severity_str(cfg->min_severity));
    fprintf(out, "%s\"fail_threshold\": \"%s\",\n", indent, elfo_audit_severity_str(cfg->fail_threshold));
    fprintf(out, "%s\"mitigations\": {\n", indent);
    fprintf(out, "%s  \"pie_or_dyn\": %s,\n", indent, rep->is_pie_or_dyn ? "true" : "false");
    fprintf(out, "%s  \"has_dynamic\": %s,\n", indent, rep->has_dynamic ? "true" : "false");
    fprintf(out, "%s  \"gnu_stack_present\": %s,\n", indent, rep->has_gnu_stack ? "true" : "false");
    fprintf(out, "%s  \"gnu_stack_executable\": %s,\n", indent, rep->gnu_stack_exec ? "true" : "false");
    fprintf(out, "%s  \"relro\": \"%s\",\n", indent, relro_str);
    fprintf(out, "%s  \"gnu_relro\": %s,\n", indent, rep->has_gnu_relro ? "true" : "false");
    fprintf(out, "%s  \"bind_now\": %s,\n", indent, rep->has_bind_now ? "true" : "false");
    fprintf(out, "%s  \"textrel\": %s,\n", indent, rep->has_textrel ? "true" : "false");
    fprintf(out, "%s  \"nx_note_stack\": %s\n", indent, rep->has_nx_note_stack ? "true" : "false");
    fprintf(out, "%s},\n", indent);

    fprintf(out, "%s\"summary\": {\n", indent);
    fprintf(out, "%s  \"total_findings\": %zu,\n", indent, rep->count);
    fprintf(out, "%s  \"suppressed\": %zu,\n", indent, rep->suppressed_count);
    fprintf(out, "%s  \"dropped\": %zu,\n", indent, rep->dropped);
    fprintf(out, "%s  \"critical\": %zu,\n", indent, rep->counts[ELFO_AUDIT_SEV_CRIT]);
    fprintf(out, "%s  \"high\": %zu,\n", indent, rep->counts[ELFO_AUDIT_SEV_HIGH]);
    fprintf(out, "%s  \"medium\": %zu,\n", indent, rep->counts[ELFO_AUDIT_SEV_MED]);
    fprintf(out, "%s  \"low\": %zu,\n", indent, rep->counts[ELFO_AUDIT_SEV_LOW]);
    fprintf(out, "%s  \"info\": %zu,\n", indent, rep->counts[ELFO_AUDIT_SEV_INFO]);
    fprintf(out, "%s  \"by_category\": {\n", indent);
    fprintf(out, "%s    \"segment\": %zu,\n", indent, rep->cat_counts[ELFO_AUDIT_CAT_SEGMENT]);
    fprintf(out, "%s    \"section\": %zu,\n", indent, rep->cat_counts[ELFO_AUDIT_CAT_SECTION]);
    fprintf(out, "%s    \"symbol\": %zu,\n", indent, rep->cat_counts[ELFO_AUDIT_CAT_SYMBOL]);
    fprintf(out, "%s    \"relocation\": %zu,\n", indent, rep->cat_counts[ELFO_AUDIT_CAT_RELOC]);
    fprintf(out, "%s    \"header\": %zu\n", indent, rep->cat_counts[ELFO_AUDIT_CAT_HEADER]);
    fprintf(out, "%s  }\n", indent);
    fprintf(out, "%s},\n", indent);

    fprintf(out, "%s\"findings\": [\n", indent);
    for (size_t i = 0u; i < rep->count; i++) {
        const ElfoAuditFinding *f = &rep->items[i];
        fprintf(out, "%s  {\n", indent);
        fprintf(out, "%s    \"rule_id\": ", indent);
        print_json_escaped(out, f->rule_id);
        fprintf(out, ",\n");
        fprintf(out, "%s    \"category\": ", indent);
        print_json_escaped(out, elfo_audit_category_str(f->category));
        fprintf(out, ",\n");
        fprintf(out, "%s    \"severity\": ", indent);
        print_json_escaped(out, elfo_audit_severity_str(f->severity));
        fprintf(out, ",\n");
        fprintf(out, "%s    \"object_kind\": ", indent);
        print_json_escaped(out, elfo_audit_object_kind_str(f->object_kind));
        fprintf(out, ",\n");
        fprintf(out, "%s    \"object_index\": %d,\n", indent, f->object_index);
        fprintf(out, "%s    \"related_index\": %d,\n", indent, f->related_index);
        fprintf(out, "%s    \"offset\": \"0x%llx\",\n", indent, (unsigned long long)f->offset);
        fprintf(out, "%s    \"title\": ", indent);
        print_json_escaped(out, f->title);
        fprintf(out, ",\n");
        fprintf(out, "%s    \"message\": ", indent);
        print_json_escaped(out, f->message);
        fprintf(out, ",\n");
        fprintf(out, "%s    \"remediation\": ", indent);
        print_json_escaped(out, f->remediation);
        fprintf(out, "\n%s  }%s\n", indent, (i + 1u < rep->count) ? "," : "");
    }
    fprintf(out, "%s]\n", indent);
}

static void render_audit_standalone_json(FILE *out,
                                         const char *path,
                                         size_t file_size,
                                         ElfoStatus status,
                                         const ElfoAuditConfig *cfg,
                                         const ElfoAuditReport *rep) {
    fprintf(out, "{\n");
    fprintf(out, "  \"tool\": \"ELFoscope\",\n");
    fprintf(out, "  \"version\": \"%s\",\n", ELFOSCOPE_VERSION_STRING);
    fprintf(out, "  \"file\": ");
    print_json_escaped(out, path);
    fprintf(out, ",\n");
    fprintf(out, "  \"file_size\": %zu,\n", file_size);
    fprintf(out, "  \"status_code\": %d,\n", (int)status);
    fprintf(out, "  \"status\": ");
    print_json_escaped(out, elfo_status_str(status));
    fprintf(out, ",\n");
    render_audit_json_body(out, "  ", cfg, rep);
    fprintf(out, "}\n");
}

static void render_json(FILE *out,
                        const char *path,
                        size_t file_size,
                        ElfoStatus status,
                        bool header_decoded,
                        const ElfoHeader *hdr,
                        const ElfoPhdr *phdrs,
                        size_t phdr_count,
                        const ElfoProgramSummary *summary,
                        const ElfoShdr *shdrs,
                        size_t shdr_count,
                        const ElfoSectionSummary *sec_summary,
                        const ElfoSym *syms,
                        size_t sym_count,
                        const ElfoReloc *relocs,
                        size_t reloc_count,
                        const ElfoSymbolSummary *sym_summary,
                        const ElfoFindingList *findings,
                        bool include_audit,
                        const ElfoAuditConfig *audit_cfg,
                        const ElfoAuditReport *audit_rep) {
    bool valid = (status == ELFO_OK) &&
                 (findings->error_count == 0u) &&
                 (findings->security_count == 0u);

    fprintf(out, "{\n");
    fprintf(out, "  \"tool\": \"ELFoscope\",\n");
    fprintf(out, "  \"version\": \"%s\",\n", ELFOSCOPE_VERSION_STRING);
    fprintf(out, "  \"file\": ");
    print_json_escaped(out, path);
    fprintf(out, ",\n");
    fprintf(out, "  \"file_size\": %zu,\n", file_size);
    fprintf(out, "  \"status_code\": %d,\n", (int)status);
    fprintf(out, "  \"status\": ");
    print_json_escaped(out, elfo_status_str(status));
    fprintf(out, ",\n");
    fprintf(out, "  \"valid\": %s,\n", valid ? "true" : "false");

    if (header_decoded) {
        fprintf(out, "  \"header\": {\n");
        fprintf(out, "    \"class\": ");
        print_json_escaped(out, elfo_class_str(hdr->ei_class));
        fprintf(out, ",\n");
        fprintf(out, "    \"data\": ");
        print_json_escaped(out, elfo_data_str(hdr->ei_data));
        fprintf(out, ",\n");
        fprintf(out, "    \"osabi\": ");
        print_json_escaped(out, elfo_osabi_str(hdr->ei_osabi));
        fprintf(out, ",\n");
        fprintf(out, "    \"type\": ");
        print_json_escaped(out, elfo_type_str(hdr->e_type));
        fprintf(out, ",\n");
        fprintf(out, "    \"machine\": ");
        print_json_escaped(out, elfo_machine_str(hdr->e_machine));
        fprintf(out, ",\n");
        fprintf(out, "    \"e_type\": %u,\n", hdr->e_type);
        fprintf(out, "    \"e_machine\": %u,\n", hdr->e_machine);
        fprintf(out, "    \"e_entry\": \"0x%llx\",\n", (unsigned long long)hdr->e_entry);
        fprintf(out, "    \"e_phoff\": %llu,\n", (unsigned long long)hdr->e_phoff);
        fprintf(out, "    \"e_shoff\": %llu,\n", (unsigned long long)hdr->e_shoff);
        fprintf(out, "    \"e_ehsize\": %u,\n", hdr->e_ehsize);
        fprintf(out, "    \"e_phentsize\": %u,\n", hdr->e_phentsize);
        fprintf(out, "    \"e_phnum\": %u,\n", hdr->e_phnum);
        fprintf(out, "    \"e_shentsize\": %u,\n", hdr->e_shentsize);
        fprintf(out, "    \"e_shnum\": %u,\n", hdr->e_shnum);
        fprintf(out, "    \"e_shstrndx\": %u\n", hdr->e_shstrndx);
        fprintf(out, "  },\n");
    } else {
        fprintf(out, "  \"header\": null,\n");
    }

    fprintf(out, "  \"program_headers\": [\n");
    for (size_t i = 0u; i < phdr_count; i++) {
        const ElfoPhdr *p = &phdrs[i];
        char flags[4];
        elfo_pflags_str(p->p_flags, flags);
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", p->index);
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_ptype_str(p->p_type));
        fprintf(out, ",\n");
        fprintf(out, "      \"p_type\": %u,\n", p->p_type);
        fprintf(out, "      \"flags\": \"%s\",\n", flags);
        fprintf(out, "      \"p_flags\": %u,\n", p->p_flags);
        fprintf(out, "      \"p_offset\": \"0x%llx\",\n", (unsigned long long)p->p_offset);
        fprintf(out, "      \"p_vaddr\": \"0x%llx\",\n", (unsigned long long)p->p_vaddr);
        fprintf(out, "      \"p_paddr\": \"0x%llx\",\n", (unsigned long long)p->p_paddr);
        fprintf(out, "      \"p_filesz\": %llu,\n", (unsigned long long)p->p_filesz);
        fprintf(out, "      \"p_memsz\": %llu,\n", (unsigned long long)p->p_memsz);
        fprintf(out, "      \"p_align\": \"0x%llx\"\n", (unsigned long long)p->p_align);
        fprintf(out, "    }%s\n", (i + 1u < phdr_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"sections\": [\n");
    for (size_t i = 0u; i < shdr_count; i++) {
        const ElfoShdr *s = &shdrs[i];
        char sflags[8];
        elfo_shflags_str(s->sh_flags, sflags);
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", s->index);
        fprintf(out, "      \"name\": ");
        print_json_escaped(out, s->name);
        fprintf(out, ",\n");
        fprintf(out, "      \"sh_name\": %u,\n", s->sh_name);
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_shtype_str(s->sh_type));
        fprintf(out, ",\n");
        fprintf(out, "      \"sh_type\": %u,\n", s->sh_type);
        fprintf(out, "      \"flags\": \"%s\",\n", sflags);
        fprintf(out, "      \"sh_flags\": \"0x%llx\",\n", (unsigned long long)s->sh_flags);
        fprintf(out, "      \"sh_addr\": \"0x%llx\",\n", (unsigned long long)s->sh_addr);
        fprintf(out, "      \"sh_offset\": \"0x%llx\",\n", (unsigned long long)s->sh_offset);
        fprintf(out, "      \"sh_size\": %llu,\n", (unsigned long long)s->sh_size);
        fprintf(out, "      \"sh_link\": %u,\n", s->sh_link);
        fprintf(out, "      \"sh_info\": %u,\n", s->sh_info);
        fprintf(out, "      \"sh_addralign\": \"0x%llx\",\n", (unsigned long long)s->sh_addralign);
        fprintf(out, "      \"sh_entsize\": %llu\n", (unsigned long long)s->sh_entsize);
        fprintf(out, "    }%s\n", (i + 1u < shdr_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"section_summary\": {\n");
    fprintf(out, "    \"effective_shnum\": %u,\n", sec_summary->effective_shnum);
    fprintf(out, "    \"effective_shstrndx\": %u,\n", sec_summary->effective_shstrndx);
    fprintf(out, "    \"extended_shnum\": %s,\n", sec_summary->extended_shnum ? "true" : "false");
    fprintf(out, "    \"extended_shstrndx\": %s,\n", sec_summary->extended_shstrndx ? "true" : "false");
    fprintf(out, "    \"progbits\": %u,\n", sec_summary->progbits_count);
    fprintf(out, "    \"nobits\": %u,\n", sec_summary->nobits_count);
    fprintf(out, "    \"symtab\": %u,\n", sec_summary->symtab_count);
    fprintf(out, "    \"dynsym\": %u,\n", sec_summary->dynsym_count);
    fprintf(out, "    \"strtab\": %u,\n", sec_summary->strtab_count);
    fprintf(out, "    \"rela\": %u,\n", sec_summary->rela_count);
    fprintf(out, "    \"rel\": %u,\n", sec_summary->rel_count);
    fprintf(out, "    \"alloc_wx\": %u,\n", sec_summary->alloc_wx_count);
    fprintf(out, "    \"file_overlaps\": %u,\n", sec_summary->file_overlap_count);
    fprintf(out, "    \"va_overlaps\": %u\n", sec_summary->va_overlap_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"symbols\": [\n");
    for (size_t i = 0u; i < sym_count; i++) {
        const ElfoSym *sym = &syms[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", sym->index);
        fprintf(out, "      \"section_index\": %u,\n", sym->section_index);
        fprintf(out, "      \"name\": ");
        print_json_escaped(out, sym->name);
        fprintf(out, ",\n");
        fprintf(out, "      \"st_name\": %u,\n", sym->st_name);
        fprintf(out, "      \"bind\": ");
        print_json_escaped(out, elfo_sym_bind_str(sym->bind));
        fprintf(out, ",\n");
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_sym_type_str(sym->type));
        fprintf(out, ",\n");
        fprintf(out, "      \"visibility\": ");
        print_json_escaped(out, elfo_sym_vis_str(sym->visibility));
        fprintf(out, ",\n");
        fprintf(out, "      \"st_shndx\": %u,\n", sym->st_shndx);
        fprintf(out, "      \"resolved_shndx\": %u,\n", sym->resolved_shndx);
        fprintf(out, "      \"st_value\": \"0x%llx\",\n", (unsigned long long)sym->st_value);
        fprintf(out, "      \"st_size\": %llu,\n", (unsigned long long)sym->st_size);
        fprintf(out, "      \"is_dynamic\": %s,\n", sym->is_dynamic ? "true" : "false");
        fprintf(out, "      \"is_defined\": %s,\n", sym->is_defined ? "true" : "false");
        fprintf(out, "      \"is_undef\": %s,\n", sym->is_undef ? "true" : "false");
        fprintf(out, "      \"is_common\": %s,\n", sym->is_common ? "true" : "false");
        fprintf(out, "      \"is_abs\": %s,\n", sym->is_abs ? "true" : "false");
        fprintf(out, "      \"uses_xindex\": %s\n", sym->uses_xindex ? "true" : "false");
        fprintf(out, "    }%s\n", (i + 1u < sym_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"relocations\": [\n");
    for (size_t i = 0u; i < reloc_count; i++) {
        const ElfoReloc *r = &relocs[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", r->index);
        fprintf(out, "      \"section_index\": %u,\n", r->section_index);
        fprintf(out, "      \"section_name\": ");
        print_json_escaped(out, r->section_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"target_shndx\": %u,\n", r->target_shndx);
        fprintf(out, "      \"target_name\": ");
        print_json_escaped(out, r->target_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"symtab_shndx\": %u,\n", r->symtab_shndx);
        fprintf(out, "      \"is_rela\": %s,\n", r->is_rela ? "true" : "false");
        fprintf(out, "      \"r_offset\": \"0x%llx\",\n", (unsigned long long)r->r_offset);
        fprintf(out, "      \"r_info\": \"0x%llx\",\n", (unsigned long long)r->r_info);
        fprintf(out, "      \"sym_idx\": %u,\n", r->sym_idx);
        fprintf(out, "      \"r_type\": %u,\n", r->r_type);
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_x86_64_reloc_str(r->r_type));
        fprintf(out, ",\n");
        fprintf(out, "      \"r_addend\": %lld,\n", (long long)r->r_addend);
        fprintf(out, "      \"sym_name\": ");
        print_json_escaped(out, r->sym_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"sym_resolved\": %s\n", r->sym_resolved ? "true" : "false");
        fprintf(out, "    }%s\n", (i + 1u < reloc_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"symbol_summary\": {\n");
    fprintf(out, "    \"symtab_count\": %u,\n", sym_summary->symtab_count);
    fprintf(out, "    \"dynsym_count\": %u,\n", sym_summary->dynsym_count);
    fprintf(out, "    \"defined_count\": %u,\n", sym_summary->defined_count);
    fprintf(out, "    \"undef_count\": %u,\n", sym_summary->undef_count);
    fprintf(out, "    \"local_count\": %u,\n", sym_summary->local_count);
    fprintf(out, "    \"global_count\": %u,\n", sym_summary->global_count);
    fprintf(out, "    \"weak_count\": %u,\n", sym_summary->weak_count);
    fprintf(out, "    \"common_count\": %u,\n", sym_summary->common_count);
    fprintf(out, "    \"abs_count\": %u,\n", sym_summary->abs_count);
    fprintf(out, "    \"rela_count\": %u,\n", sym_summary->rela_count);
    fprintf(out, "    \"rel_count\": %u,\n", sym_summary->rel_count);
    fprintf(out, "    \"unresolved_reloc_count\": %u\n", sym_summary->unresolved_reloc_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"summary\": {\n");
    fprintf(out, "    \"pt_load_count\": %u,\n", summary->load_count);
    fprintf(out, "    \"wx_segments\": %u,\n", summary->wx_count);
    fprintf(out, "    \"exec_segments\": %u,\n", summary->exec_count);
    fprintf(out, "    \"va_overlaps\": %u,\n", summary->overlap_va_count);
    fprintf(out, "    \"file_overlaps\": %u,\n", summary->overlap_file_count);
    fprintf(out, "    \"gnu_stack_present\": %s,\n", summary->has_gnu_stack ? "true" : "false");
    fprintf(out, "    \"gnu_stack_executable\": %s,\n", summary->gnu_stack_exec ? "true" : "false");
    fprintf(out, "    \"warnings\": %zu,\n", findings->warn_count);
    fprintf(out, "    \"errors\": %zu,\n", findings->error_count);
    fprintf(out, "    \"security_findings\": %zu\n", findings->security_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"findings\": [\n");
    for (size_t i = 0u; i < findings->count; i++) {
        const ElfoFinding *f = &findings->items[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"severity\": ");
        print_json_escaped(out, elfo_severity_str(f->severity));
        fprintf(out, ",\n");
        fprintf(out, "      \"code\": ");
        print_json_escaped(out, f->code);
        fprintf(out, ",\n");
        fprintf(out, "      \"segment_index\": %d,\n", f->segment_index);
        fprintf(out, "      \"offset\": \"0x%llx\",\n", (unsigned long long)f->offset);
        fprintf(out, "      \"message\": ");
        print_json_escaped(out, f->message);
        fprintf(out, "\n    }%s\n", (i + 1u < findings->count) ? "," : "");
    }
    if (include_audit && audit_cfg && audit_rep) {
        fprintf(out, "  ],\n");
        fprintf(out, "  \"audit\": {\n");
        render_audit_json_body(out, "    ", audit_cfg, audit_rep);
        fprintf(out, "  }\n");
    } else {
        fprintf(out, "  ]\n");
    }
    fprintf(out, "}\n");
}

static void render_audit_text(FILE *out,
                              const ElfoAuditConfig *cfg,
                              const ElfoAuditReport *rep) {
    const char *relro_str = !rep->has_dynamic ? "N/A" :
                            (rep->has_gnu_relro && rep->has_bind_now) ? "FULL" :
                            (rep->has_gnu_relro) ? "PARTIAL" : "NONE";

    fprintf(out, "\nSecurity Audit Summary:\n");
    fprintf(out, "  Verdict     : %s (risk=%u/100, min-sev=%s, fail-on=%s)\n",
            elfo_audit_verdict_str(rep->verdict), rep->risk_score,
            elfo_audit_severity_str(cfg->min_severity),
            elfo_audit_severity_str(cfg->fail_threshold));
    fprintf(out, "  Mitigations : PIE=%s | NX-Stack=%s | RELRO=%s | TEXTREL=%s\n",
            rep->is_pie_or_dyn ? "yes" : "no",
            (rep->has_gnu_stack && !rep->gnu_stack_exec) ? "yes" : "NO",
            relro_str,
            rep->has_textrel ? "YES" : "no");
    fprintf(out, "  Counts      : CRIT=%zu HIGH=%zu MED=%zu LOW=%zu INFO=%zu (suppressed=%zu)\n",
            rep->counts[ELFO_AUDIT_SEV_CRIT], rep->counts[ELFO_AUDIT_SEV_HIGH],
            rep->counts[ELFO_AUDIT_SEV_MED], rep->counts[ELFO_AUDIT_SEV_LOW],
            rep->counts[ELFO_AUDIT_SEV_INFO], rep->suppressed_count);

    for (size_t i = 0u; i < rep->count; i++) {
        const ElfoAuditFinding *f = &rep->items[i];
        fprintf(out, "  - [%s] %s (%s",
                elfo_audit_severity_str(f->severity), f->rule_id,
                elfo_audit_object_kind_str(f->object_kind));
        if (f->object_index >= 0) {
            fprintf(out, "#%d", f->object_index);
        }
        fprintf(out, "): %s\n", f->message);
        if (f->remediation[0] != '\0') {
            fprintf(out, "      Fix: %s\n", f->remediation);
        }
    }
}

static void render_text(FILE *out,
                        CliCommand cmd,
                        const char *path,
                        size_t file_size,
                        ElfoStatus status,
                        bool header_decoded,
                        const ElfoHeader *hdr,
                        const ElfoPhdr *phdrs,
                        size_t phdr_count,
                        const ElfoProgramSummary *summary,
                        const ElfoShdr *shdrs,
                        size_t shdr_count,
                        const ElfoSectionSummary *sec_summary,
                        const ElfoSym *syms,
                        size_t sym_count,
                        const ElfoReloc *relocs,
                        size_t reloc_count,
                        const ElfoSymbolSummary *sym_summary,
                        const ElfoFindingList *findings,
                        bool include_audit,
                        const ElfoAuditConfig *audit_cfg,
                        const ElfoAuditReport *audit_rep) {
    bool valid = (status == ELFO_OK) &&
                 (findings->error_count == 0u) &&
                 (findings->security_count == 0u);

    fprintf(out, "ELFoscope v%s — %s (%zu bytes)\n",
            ELFOSCOPE_VERSION_STRING, path, file_size);
    fprintf(out, "Status : %s\n", valid ? "VALID" : elfo_status_str(status));

    if (cmd == CMD_INSPECT && header_decoded) {
        fprintf(out, "\nELF64 Header:\n");
        fprintf(out, "  Class       : %s (%u)\n", elfo_class_str(hdr->ei_class), hdr->ei_class);
        fprintf(out, "  Data        : %s (%u)\n", elfo_data_str(hdr->ei_data), hdr->ei_data);
        fprintf(out, "  OS/ABI      : %s (%u)\n", elfo_osabi_str(hdr->ei_osabi), hdr->ei_osabi);
        fprintf(out, "  Type        : %s\n", elfo_type_str(hdr->e_type));
        fprintf(out, "  Machine     : %s (%u)\n", elfo_machine_str(hdr->e_machine), hdr->e_machine);
        fprintf(out, "  Entry point : 0x%llx\n", (unsigned long long)hdr->e_entry);
        fprintf(out, "  Phdr table  : off=0x%llx entsize=%u count=%u\n",
                (unsigned long long)hdr->e_phoff, hdr->e_phentsize, hdr->e_phnum);
        fprintf(out, "  Shdr table  : off=0x%llx entsize=%u count=%u eff=%u shstrndx=%u%s\n",
                (unsigned long long)hdr->e_shoff, hdr->e_shentsize, hdr->e_shnum,
                sec_summary->effective_shnum, sec_summary->effective_shstrndx,
                (sec_summary->extended_shnum || sec_summary->extended_shstrndx) ? " [XINDEX]" : "");

        fprintf(out, "\nProgram Headers (%zu):\n", phdr_count);
        if (phdr_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx  Type           Flags  Offset             VAddr              FileSz     MemSz      Align\n");
            for (size_t i = 0u; i < phdr_count; i++) {
                const ElfoPhdr *p = &phdrs[i];
                char flags[4];
                elfo_pflags_str(p->p_flags, flags);
                fprintf(out, "  [%2u] %-13s  %-5s  0x%016llx 0x%016llx 0x%08llx 0x%08llx 0x%llx\n",
                        p->index, elfo_ptype_str(p->p_type), flags,
                        (unsigned long long)p->p_offset,
                        (unsigned long long)p->p_vaddr,
                        (unsigned long long)p->p_filesz,
                        (unsigned long long)p->p_memsz,
                        (unsigned long long)p->p_align);
            }
        }

        fprintf(out, "\nSection Headers (%zu):\n", shdr_count);
        if (shdr_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx  Name              Type           Flags    Offset             Addr               Size       Lk  ES\n");
            for (size_t i = 0u; i < shdr_count; i++) {
                const ElfoShdr *s = &shdrs[i];
                char sflags[8];
                elfo_shflags_str(s->sh_flags, sflags);
                fprintf(out, "  [%2u] %-16.16s  %-13.13s  %-7s  0x%016llx 0x%016llx 0x%08llx %-3u %llu\n",
                        s->index,
                        s->name[0] ? s->name : "<unnamed>",
                        elfo_shtype_str(s->sh_type),
                        sflags,
                        (unsigned long long)s->sh_offset,
                        (unsigned long long)s->sh_addr,
                        (unsigned long long)s->sh_size,
                        s->sh_link,
                        (unsigned long long)s->sh_entsize);
            }
        }

        fprintf(out, "\nSymbols (%zu):\n", sym_count);
        if (sym_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx   Table   Bind    Type       Vis        Ndx     Value              Size     Name\n");
            for (size_t i = 0u; i < sym_count; i++) {
                const ElfoSym *sym = &syms[i];
                char ndx_buf[16];
                if (sym->st_shndx == ELFO_SHN_UNDEF) {
                    snprintf(ndx_buf, sizeof(ndx_buf), "UND");
                } else if (sym->st_shndx == ELFO_SHN_ABS) {
                    snprintf(ndx_buf, sizeof(ndx_buf), "ABS");
                } else if (sym->st_shndx == ELFO_SHN_COMMON) {
                    snprintf(ndx_buf, sizeof(ndx_buf), "COM");
                } else {
                    snprintf(ndx_buf, sizeof(ndx_buf), "%u", sym->resolved_shndx);
                }
                fprintf(out, "  [%3u] %-6s  %-6s  %-9s  %-9s  %-6s  0x%016llx %-7llu  %s\n",
                        sym->index,
                        sym->is_dynamic ? "DYNSYM" : "SYMTAB",
                        elfo_sym_bind_str(sym->bind),
                        elfo_sym_type_str(sym->type),
                        elfo_sym_vis_str(sym->visibility),
                        ndx_buf,
                        (unsigned long long)sym->st_value,
                        (unsigned long long)sym->st_size,
                        sym->name[0] ? sym->name : "<none>");
            }
        }

        fprintf(out, "\nRelocations (%zu):\n", reloc_count);
        if (reloc_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx   Section            Offset             Type                   SymIdx  Addend      Symbol\n");
            for (size_t i = 0u; i < reloc_count; i++) {
                const ElfoReloc *r = &relocs[i];
                fprintf(out, "  [%3u] %-17.17s  0x%016llx %-21.21s  %-6u  %-10lld  %s\n",
                        r->index,
                        r->section_name[0] ? r->section_name : "<reloc>",
                        (unsigned long long)r->r_offset,
                        elfo_x86_64_reloc_str(r->r_type),
                        r->sym_idx,
                        (long long)r->r_addend,
                        r->sym_name[0] ? r->sym_name : "<none>");
            }
        }
    }

    fprintf(out, "\nPT_LOAD & Validation Summary:\n");
    fprintf(out, "  PT_LOAD segments : %u (exec=%u, W+X=%u, VA-overlaps=%u)\n",
            summary->load_count, summary->exec_count,
            summary->wx_count, summary->overlap_va_count);
    fprintf(out, "  Sections         : %u (PROGBITS=%u NOBITS=%u SYMTAB=%u STRTAB=%u RELA=%u REL=%u W+X=%u)\n",
            sec_summary->total_count, sec_summary->progbits_count, sec_summary->nobits_count,
            sec_summary->symtab_count + sec_summary->dynsym_count, sec_summary->strtab_count,
            sec_summary->rela_count, sec_summary->rel_count, sec_summary->alloc_wx_count);
    fprintf(out, "  Symbols          : %u symtab, %u dynsym (def=%u undef=%u local=%u global=%u weak=%u common=%u abs=%u)\n",
            sym_summary->symtab_count, sym_summary->dynsym_count,
            sym_summary->defined_count, sym_summary->undef_count,
            sym_summary->local_count, sym_summary->global_count,
            sym_summary->weak_count, sym_summary->common_count, sym_summary->abs_count);
    fprintf(out, "  Relocations      : %u RELA, %u REL (unresolved=%u)\n",
            sym_summary->rela_count, sym_summary->rel_count, sym_summary->unresolved_reloc_count);
    if (reloc_count > 0u) {
        uint32_t pc_c = 0u, abs_c = 0u, got_c = 0u, oth_c = 0u;
        for (size_t i = 0u; i < reloc_count; i++) {
            ElfoRelocClass rc = elfo_x86_64_reloc_class(relocs[i].r_type);
            if (rc == ELFO_RCLASS_PCREL) pc_c++;
            else if (rc == ELFO_RCLASS_ABS) abs_c++;
            else if (rc == ELFO_RCLASS_GOTTLS) got_c++;
            else if (rc != ELFO_RCLASS_NONE) oth_c++;
        }
        fprintf(out, "  Reloc classes    : PC-rel=%u, Abs=%u, GOT/TLS=%u, Other=%u\n",
                pc_c, abs_c, got_c, oth_c);
    }
    if (summary->has_load_bounds) {
        fprintf(out, "  Virtual span     : 0x%llx .. 0x%llx\n",
                (unsigned long long)summary->min_vaddr,
                (unsigned long long)summary->max_vaddr);
    }
    fprintf(out, "  Findings         : %zu error(s), %zu security, %zu warning(s)\n",
            findings->error_count, findings->security_count, findings->warn_count);

    for (size_t i = 0u; i < findings->count; i++) {
        const ElfoFinding *f = &findings->items[i];
        fprintf(out, "  - [%s] %s", elfo_severity_str(f->severity), f->code);
        if (f->segment_index >= 0) {
            fprintf(out, " (seg #%d)", f->segment_index);
        }
        fprintf(out, ": %s\n", f->message);
    }

    if (include_audit && audit_cfg && audit_rep) {
        render_audit_text(out, audit_cfg, audit_rep);
    }
}

static void render_link_json(FILE *out,
                             ElfoStatus status,
                             const ElfoLinkConfig *cfg,
                             const ElfoLinkGraph *graph,
                             const ElfoLinkReport *rep) {
    const char *entry_prov = (rep->entry_found && rep->entry_obj_index >= 0 &&
                              (size_t)rep->entry_obj_index < graph->object_count)
                             ? graph->objects[rep->entry_obj_index].display_name
                             : "";

    fprintf(out, "{\n");
    fprintf(out, "  \"tool\": \"ELFoscope\",\n");
    fprintf(out, "  \"version\": \"%s\",\n", ELFOSCOPE_VERSION_STRING);
    fprintf(out, "  \"command\": \"link\",\n");
    fprintf(out, "  \"status_code\": %d,\n", (int)status);
    fprintf(out, "  \"status\": ");
    print_json_escaped(out, elfo_status_str(status));
    fprintf(out, ",\n");
    fprintf(out, "  \"verdict\": \"%s\",\n", elfo_link_verdict_str(rep->verdict));
    fprintf(out, "  \"strict\": %s,\n", cfg->strict ? "true" : "false");
    fprintf(out, "  \"truncated\": %s,\n", graph->truncated ? "true" : "false");

    fprintf(out, "  \"entry\": {\n");
    fprintf(out, "    \"symbol\": ");
    print_json_escaped(out, rep->entry_symbol);
    fprintf(out, ",\n");
    fprintf(out, "    \"checked\": %s,\n", rep->entry_checked ? "true" : "false");
    fprintf(out, "    \"found\": %s,\n", rep->entry_found ? "true" : "false");
    fprintf(out, "    \"provider_object\": ");
    print_json_escaped(out, entry_prov);
    fprintf(out, "\n  },\n");

    fprintf(out, "  \"summary\": {\n");
    fprintf(out, "    \"inputs\": %u,\n", rep->total_inputs);
    fprintf(out, "    \"objects\": %u,\n", rep->total_objects);
    fprintf(out, "    \"archives\": %u,\n", rep->archive_count);
    fprintf(out, "    \"archive_members_total\": %u,\n", rep->archive_members_total);
    fprintf(out, "    \"archive_members_needed\": %u,\n", rep->archive_members_needed);
    fprintf(out, "    \"archive_members_unused\": %u,\n", rep->archive_members_unused);
    fprintf(out, "    \"strong_resolved\": %u,\n", rep->strong_resolved_count);
    fprintf(out, "    \"weak_resolved\": %u,\n", rep->weak_resolved_count);
    fprintf(out, "    \"weak_overridden\": %u,\n", rep->weak_overridden_count);
    fprintf(out, "    \"common_symbols\": %u,\n", rep->common_symbol_count);
    fprintf(out, "    \"multi_common\": %u,\n", rep->multi_common_count);
    fprintf(out, "    \"duplicate_strong\": %u,\n", rep->duplicate_strong_count);
    fprintf(out, "    \"unresolved_symbols\": %u,\n", rep->unresolved_symbol_count);
    fprintf(out, "    \"weak_undef\": %u,\n", rep->weak_undef_count);
    fprintf(out, "    \"edges\": %u,\n", rep->edge_count);
    fprintf(out, "    \"cycles\": %u,\n", rep->cycle_count);
    fprintf(out, "    \"archive_order_issues\": %u,\n", rep->archive_order_issues);
    fprintf(out, "    \"errors\": %zu,\n", rep->error_count);
    fprintf(out, "    \"warnings\": %zu,\n", rep->warn_count);
    fprintf(out, "    \"info\": %zu\n", rep->info_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"inputs\": [\n");
    for (size_t i = 0u; i < graph->input_count; i++) {
        const ElfoLinkInputInfo *inp = &graph->inputs[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", inp->index);
        fprintf(out, "      \"path\": ");
        print_json_escaped(out, inp->path);
        fprintf(out, ",\n");
        fprintf(out, "      \"kind\": \"%s\",\n", elfo_link_input_kind_str(inp->kind));
        fprintf(out, "      \"valid\": %s,\n", inp->valid ? "true" : "false");
        fprintf(out, "      \"members_total\": %u,\n", inp->member_count);
        fprintf(out, "      \"members_needed\": %u,\n", inp->needed_member_count);
        fprintf(out, "      \"members_unused\": %u\n", inp->unused_member_count);
        fprintf(out, "    }%s\n", (i + 1u < graph->input_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"objects\": [\n");
    for (size_t i = 0u; i < graph->object_count; i++) {
        const ElfoLinkObject *o = &graph->objects[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", o->obj_index);
        fprintf(out, "      \"input_index\": %u,\n", o->input_index);
        fprintf(out, "      \"display_name\": ");
        print_json_escaped(out, o->display_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"input_name\": ");
        print_json_escaped(out, o->input_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"member_name\": ");
        print_json_escaped(out, o->member_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"from_archive\": %s,\n", o->from_archive ? "true" : "false");
        fprintf(out, "      \"archive_needed\": %s,\n", o->archive_needed ? "true" : "false");
        fprintf(out, "      \"single_pass_extracted\": %s,\n", o->single_pass_extracted ? "true" : "false");
        fprintf(out, "      \"valid\": %s,\n", o->valid_elf ? "true" : "false");
        fprintf(out, "      \"member_offset\": %llu,\n", (unsigned long long)o->member_offset);
        fprintf(out, "      \"member_size\": %llu,\n", (unsigned long long)o->member_size);
        fprintf(out, "      \"defined_count\": %u,\n", o->defined_count);
        fprintf(out, "      \"undef_count\": %u,\n", o->undef_count);
        fprintf(out, "      \"common_count\": %u,\n", o->common_count);
        fprintf(out, "      \"reloc_count\": %u,\n", o->reloc_count);
        fprintf(out, "      \"has_note_gnu_stack\": %s,\n", o->has_note_gnu_stack ? "true" : "false");
        fprintf(out, "      \"exec_gnu_stack\": %s\n", o->exec_gnu_stack ? "true" : "false");
        fprintf(out, "    }%s\n", (i + 1u < graph->object_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    size_t active_sym_total = 0u;
    for (size_t i = 0u; i < graph->symbol_count; i++) {
        const ElfoLinkSymbol *s = &graph->symbols[i];
        if (s->strong_def_count + s->weak_def_count + s->common_def_count +
            s->undef_ref_count + s->weak_undef_ref_count > 0u) {
            active_sym_total++;
        }
    }
    fprintf(out, "  \"symbols\": [\n");
    size_t sym_emitted = 0u;
    for (size_t i = 0u; i < graph->symbol_count; i++) {
        const ElfoLinkSymbol *s = &graph->symbols[i];
        if (s->strong_def_count + s->weak_def_count + s->common_def_count +
            s->undef_ref_count + s->weak_undef_ref_count == 0u) {
            continue;
        }
        const char *prov = (s->provider_obj >= 0 && (size_t)s->provider_obj < graph->object_count)
                           ? graph->objects[s->provider_obj].display_name : "";
        fprintf(out, "    {\n");
        fprintf(out, "      \"name\": ");
        print_json_escaped(out, s->name);
        fprintf(out, ",\n");
        fprintf(out, "      \"class\": \"%s\",\n", elfo_link_sym_class_str(s->sym_class));
        fprintf(out, "      \"provider_obj\": %d,\n", s->provider_obj);
        fprintf(out, "      \"provider\": ");
        print_json_escaped(out, prov);
        fprintf(out, ",\n");
        fprintf(out, "      \"bind\": \"%s\",\n",
                (s->provider_obj >= 0) ? elfo_sym_bind_str(s->provider_bind) : "UNDEF");
        fprintf(out, "      \"type\": \"%s\",\n",
                (s->provider_obj >= 0) ? elfo_sym_type_str(s->provider_type) : "NOTYPE");
        fprintf(out, "      \"visibility\": \"%s\",\n",
                (s->provider_obj >= 0) ? elfo_sym_vis_str(s->provider_vis) : "DEFAULT");
        fprintf(out, "      \"size\": %llu,\n", (unsigned long long)s->provider_size);
        fprintf(out, "      \"align\": %llu,\n", (unsigned long long)s->provider_align);
        fprintf(out, "      \"strong_defs\": %u,\n", s->strong_def_count);
        fprintf(out, "      \"weak_defs\": %u,\n", s->weak_def_count);
        fprintf(out, "      \"common_defs\": %u,\n", s->common_def_count);
        fprintf(out, "      \"undef_refs\": %u,\n", s->undef_ref_count);
        fprintf(out, "      \"weak_undef_refs\": %u,\n", s->weak_undef_ref_count);
        fprintf(out, "      \"reloc_refs\": %u\n", s->reloc_ref_count);
        fprintf(out, "    }%s\n", (++sym_emitted < active_sym_total) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"edges\": [\n");
    for (size_t i = 0u; i < graph->edge_count; i++) {
        const ElfoLinkEdge *e = &graph->edges[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"consumer_obj\": %u,\n", e->consumer_obj);
        fprintf(out, "      \"consumer\": ");
        print_json_escaped(out, graph->objects[e->consumer_obj].display_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"provider_obj\": %u,\n", e->provider_obj);
        fprintf(out, "      \"provider\": ");
        print_json_escaped(out, graph->objects[e->provider_obj].display_name);
        fprintf(out, ",\n");
        fprintf(out, "      \"symbol\": ");
        print_json_escaped(out, e->symbol);
        fprintf(out, ",\n");
        fprintf(out, "      \"crosses_archive\": %s,\n", e->crosses_archive ? "true" : "false");
        fprintf(out, "      \"order_inversion\": %s,\n", e->order_inversion ? "true" : "false");
        fprintf(out, "      \"reloc_count\": %u\n", e->reloc_count);
        fprintf(out, "    }%s\n", (i + 1u < graph->edge_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"cycles\": [\n");
    for (size_t i = 0u; i < graph->cycle_count; i++) {
        const ElfoLinkCycle *cy = &graph->cycles[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"crosses_archive_boundary\": %s,\n",
                cy->crosses_archive_boundary ? "true" : "false");
        fprintf(out, "      \"objects\": [");
        for (size_t k = 0u; k < cy->length; k++) {
            print_json_escaped(out, graph->objects[cy->obj_indices[k]].display_name);
            if (k + 1u < cy->length) {
                fputs(", ", out);
            }
        }
        fprintf(out, "]\n    }%s\n", (i + 1u < graph->cycle_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"topological_order\": [");
    for (size_t i = 0u; i < graph->topo_count; i++) {
        print_json_escaped(out, graph->objects[graph->topo_order[i]].display_name);
        if (i + 1u < graph->topo_count) {
            fputs(", ", out);
        }
    }
    fprintf(out, "],\n");

    fprintf(out, "  \"recommended_input_order\": [");
    for (size_t i = 0u; i < graph->recommended_input_count; i++) {
        print_json_escaped(out, graph->inputs[graph->recommended_input_order[i]].path);
        if (i + 1u < graph->recommended_input_count) {
            fputs(", ", out);
        }
    }
    fprintf(out, "],\n");

    const ElfoLinkRelocStats *rs = &rep->reloc_stats;
    fprintf(out, "  \"relocation_intelligence\": {\n");
    fprintf(out, "    \"total\": %u,\n", rs->total_relocs);
    fprintf(out, "    \"pc_relative\": %u,\n", rs->pc_rel_count);
    fprintf(out, "    \"absolute\": %u,\n", rs->abs_count);
    fprintf(out, "    \"got_tls\": %u,\n", rs->got_tls_count);
    fprintf(out, "    \"other\": %u,\n", rs->other_count);
    fprintf(out, "    \"undef_relocs\": %u,\n", rs->undef_reloc_count);
    fprintf(out, "    \"non_pic\": %u,\n", rs->non_pic_reloc_count);
    fprintf(out, "    \"textrel_risk\": %u,\n", rs->textrel_risk_count);
    fprintf(out, "    \"oob\": %u,\n", rs->oob_reloc_count);
    fprintf(out, "    \"unaligned\": %u,\n", rs->unaligned_reloc_count);
    fprintf(out, "    \"signed32_risk\": %u,\n", rs->signed32_risk_count);
    fprintf(out, "    \"notes\": [\n");
    for (size_t i = 0u; i < graph->reloc_note_count; i++) {
        const ElfoLinkRelocNote *n = &graph->reloc_notes[i];
        fprintf(out, "      {\n");
        fprintf(out, "        \"obj_index\": %u,\n", n->obj_index);
        fprintf(out, "        \"object\": ");
        print_json_escaped(out, graph->objects[n->obj_index].display_name);
        fprintf(out, ",\n");
        fprintf(out, "        \"reloc_index\": %u,\n", n->reloc_index);
        fprintf(out, "        \"type\": \"%s\",\n", elfo_x86_64_reloc_str(n->r_type));
        fprintf(out, "        \"r_offset\": \"0x%llx\",\n", (unsigned long long)n->r_offset);
        fprintf(out, "        \"r_addend\": %lld,\n", (long long)n->r_addend);
        fprintf(out, "        \"section\": ");
        print_json_escaped(out, n->section_name);
        fprintf(out, ",\n");
        fprintf(out, "        \"target_section\": ");
        print_json_escaped(out, n->target_name);
        fprintf(out, ",\n");
        fprintf(out, "        \"symbol\": ");
        print_json_escaped(out, n->sym_name);
        fprintf(out, ",\n");
        fprintf(out, "        \"kind\": ");
        print_json_escaped(out, n->kind);
        fprintf(out, ",\n");
        fprintf(out, "        \"detail\": ");
        print_json_escaped(out, n->detail);
        fprintf(out, "\n      }%s\n", (i + 1u < graph->reloc_note_count) ? "," : "");
    }
    fprintf(out, "    ]\n");
    fprintf(out, "  },\n");

    fprintf(out, "  \"diagnostics\": [\n");
    for (size_t i = 0u; i < rep->count; i++) {
        const ElfoLinkDiagnostic *d = &rep->items[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"severity\": \"%s\",\n", elfo_link_severity_str(d->severity));
        fprintf(out, "      \"code\": ");
        print_json_escaped(out, d->code);
        fprintf(out, ",\n");
        fprintf(out, "      \"symbol\": ");
        print_json_escaped(out, d->symbol);
        fprintf(out, ",\n");
        fprintf(out, "      \"consumer\": ");
        print_json_escaped(out, d->consumer);
        fprintf(out, ",\n");
        fprintf(out, "      \"provider\": ");
        print_json_escaped(out, d->provider);
        fprintf(out, ",\n");
        fprintf(out, "      \"reloc_context\": ");
        print_json_escaped(out, d->reloc_ctx);
        fprintf(out, ",\n");
        fprintf(out, "      \"message\": ");
        print_json_escaped(out, d->message);
        fprintf(out, ",\n");
        fprintf(out, "      \"hint\": ");
        print_json_escaped(out, d->hint);
        fprintf(out, "\n    }%s\n", (i + 1u < rep->count) ? "," : "");
    }
    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

static void render_link_text(FILE *out,
                             ElfoStatus status,
                             const ElfoLinkConfig *cfg,
                             const ElfoLinkGraph *graph,
                             const ElfoLinkReport *rep) {
    fprintf(out, "ELFoscope v%s — Linker Intelligence (%u input(s), %u object(s))\n",
            ELFOSCOPE_VERSION_STRING, rep->total_inputs, rep->total_objects);
    fprintf(out, "Verdict : %s (status=%s%s)\n",
            elfo_link_verdict_str(rep->verdict),
            elfo_status_str(status),
            cfg->strict ? ", strict" : "");
    if (rep->entry_checked) {
        if (rep->entry_found && rep->entry_obj_index >= 0) {
            fprintf(out, "Entry   : '%s' FOUND in %s\n",
                    rep->entry_symbol,
                    graph->objects[rep->entry_obj_index].display_name);
        } else {
            fprintf(out, "Entry   : '%s' MISSING\n", rep->entry_symbol);
        }
    }

    fprintf(out, "\nInputs (%zu):\n", graph->input_count);
    for (size_t i = 0u; i < graph->input_count; i++) {
        const ElfoLinkInputInfo *inp = &graph->inputs[i];
        fprintf(out, "  [%zu] %-7s %-4s %s",
                i, elfo_link_input_kind_str(inp->kind),
                inp->valid ? "OK" : "ERR", inp->path);
        if (inp->kind == ELFO_LINK_INPUT_ARCHIVE) {
            fprintf(out, " (members=%u, needed=%u, unused=%u)",
                    inp->member_count, inp->needed_member_count, inp->unused_member_count);
        }
        fprintf(out, "\n");
    }

    fprintf(out, "\nLinkage Summary:\n");
    fprintf(out, "  Symbols      : strong=%u weak=%u weak_overridden=%u common=%u multi_common=%u dup_strong=%u unresolved=%u weak_undef=%u\n",
            rep->strong_resolved_count, rep->weak_resolved_count,
            rep->weak_overridden_count, rep->common_symbol_count,
            rep->multi_common_count, rep->duplicate_strong_count,
            rep->unresolved_symbol_count, rep->weak_undef_count);
    fprintf(out, "  Archives     : %u archive(s), %u total member(s), %u needed, %u unused, %u order issue(s)\n",
            rep->archive_count, rep->archive_members_total,
            rep->archive_members_needed, rep->archive_members_unused,
            rep->archive_order_issues);

    const ElfoLinkRelocStats *rs = &rep->reloc_stats;
    fprintf(out, "  Relocations  : total=%u (PC-rel=%u, Abs=%u, GOT/TLS=%u, Other=%u) | undef=%u non-PIC=%u TEXTREL-risk=%u OOB=%u unaligned=%u s32-risk=%u\n",
            rs->total_relocs, rs->pc_rel_count, rs->abs_count,
            rs->got_tls_count, rs->other_count, rs->undef_reloc_count,
            rs->non_pic_reloc_count, rs->textrel_risk_count,
            rs->oob_reloc_count, rs->unaligned_reloc_count, rs->signed32_risk_count);

    fprintf(out, "\nDependency Edges (%zu):\n", graph->edge_count);
    if (graph->edge_count == 0u) {
        fprintf(out, "  (none)\n");
    } else {
        for (size_t i = 0u; i < graph->edge_count; i++) {
            const ElfoLinkEdge *e = &graph->edges[i];
            fprintf(out, "  %s -> %s  [sym=%s, relocs=%u%s]\n",
                    graph->objects[e->consumer_obj].display_name,
                    graph->objects[e->provider_obj].display_name,
                    e->symbol, e->reloc_count,
                    e->order_inversion ? ", ORDER-INVERSION" : "");
        }
    }

    if (graph->cycle_count > 0u) {
        fprintf(out, "\nDependency Cycles (%zu):\n", graph->cycle_count);
        for (size_t i = 0u; i < graph->cycle_count; i++) {
            const ElfoLinkCycle *cy = &graph->cycles[i];
            fprintf(out, "  [%zu]%s ", i, cy->crosses_archive_boundary ? " [ARCHIVE-BOUNDARY]" : "");
            for (size_t k = 0u; k < cy->length; k++) {
                fprintf(out, "%s -> ", graph->objects[cy->obj_indices[k]].display_name);
            }
            fprintf(out, "%s\n", graph->objects[cy->obj_indices[0]].display_name);
        }
    }

    if (graph->topo_count > 0u) {
        fprintf(out, "\nTopological Link Order%s:\n  ",
                graph->topo_has_cycle ? " (broken at cycle)" : "");
        for (size_t i = 0u; i < graph->topo_count; i++) {
            fprintf(out, "%s%s",
                    graph->objects[graph->topo_order[i]].display_name,
                    (i + 1u < graph->topo_count) ? " -> " : "\n");
        }
    }

    if (graph->recommended_input_count > 1u) {
        fprintf(out, "Recommended Input Order:\n  ");
        for (size_t i = 0u; i < graph->recommended_input_count; i++) {
            fprintf(out, "%s%s",
                    graph->inputs[graph->recommended_input_order[i]].path,
                    (i + 1u < graph->recommended_input_count) ? " " : "\n");
        }
    }

    fprintf(out, "\nDiagnostics (%zu: %zu error(s), %zu warning(s), %zu info):\n",
            rep->count, rep->error_count, rep->warn_count, rep->info_count);
    for (size_t i = 0u; i < rep->count; i++) {
        const ElfoLinkDiagnostic *d = &rep->items[i];
        fprintf(out, "  - [%s] %s", elfo_link_severity_str(d->severity), d->code);
        if (d->symbol[0] != '\0') {
            fprintf(out, " (%s)", d->symbol);
        }
        fprintf(out, ": %s\n", d->message);
        if (d->reloc_ctx[0] != '\0') {
            fprintf(out, "      Reloc: %s\n", d->reloc_ctx);
        }
        if (d->hint[0] != '\0') {
            fprintf(out, "      Hint : %s\n", d->hint);
        }
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("ELFoscope %s\n", ELFOSCOPE_VERSION_STRING);
        return 0;
    }

    CliCommand cmd;
    if (strcmp(argv[1], "inspect") == 0) {
        cmd = CMD_INSPECT;
    } else if (strcmp(argv[1], "validate") == 0) {
        cmd = CMD_VALIDATE;
    } else if (strcmp(argv[1], "audit") == 0) {
        cmd = CMD_AUDIT;
    } else if (strcmp(argv[1], "link") == 0) {
        cmd = CMD_LINK;
    } else if (strcmp(argv[1], "tui") == 0) {
        cmd = CMD_TUI;
    } else {
        fprintf(stderr, "Unknown command: %s\n\n", argv[1]);
        print_usage(stderr);
        return 2;
    }

    bool json_mode = false;
    bool text_fallback = false;
    bool audit_mode = (cmd == CMD_AUDIT);
    bool strict_mode = false;
    bool explicit_fail_on = false;
    ElfoAuditConfig audit_cfg;
    elfo_audit_config_init(&audit_cfg);
    ElfoLinkConfig link_cfg;
    elfo_link_config_init(&link_cfg);
    const char *path = NULL;
    const char *link_paths[ELFO_LINK_MAX_INPUTS];
    size_t link_path_count = 0u;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && cmd != CMD_TUI) {
            json_mode = true;
        } else if (strcmp(argv[i], "--audit") == 0 && cmd != CMD_TUI && cmd != CMD_LINK) {
            audit_mode = true;
        } else if (strcmp(argv[i], "--strict") == 0 && cmd != CMD_TUI) {
            strict_mode = true;
            if (cmd == CMD_LINK) {
                link_cfg.strict = true;
            } else {
                audit_mode = true;
            }
        } else if (strcmp(argv[i], "--entry") == 0 && cmd == CMD_LINK) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Invalid or missing symbol name for --entry\n");
                return 2;
            }
            snprintf(link_cfg.entry_symbol, sizeof(link_cfg.entry_symbol), "%s", argv[i + 1]);
            link_cfg.check_entry = true;
            i++;
        } else if (strcmp(argv[i], "--min-severity") == 0 && cmd != CMD_TUI && cmd != CMD_LINK) {
            if (i + 1 >= argc || !elfo_audit_parse_severity(argv[i + 1], &audit_cfg.min_severity)) {
                fprintf(stderr, "Invalid or missing value for --min-severity (expected info|low|med|high|crit)\n");
                return 2;
            }
            audit_mode = true;
            i++;
        } else if (strcmp(argv[i], "--fail-on") == 0 && cmd != CMD_TUI && cmd != CMD_LINK) {
            if (i + 1 >= argc || !elfo_audit_parse_severity(argv[i + 1], &audit_cfg.fail_threshold)) {
                fprintf(stderr, "Invalid or missing value for --fail-on (expected info|low|med|high|crit)\n");
                return 2;
            }
            explicit_fail_on = true;
            audit_mode = true;
            i++;
        } else if (strcmp(argv[i], "--disable-rule") == 0 && cmd != CMD_TUI && cmd != CMD_LINK) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing rule ID for --disable-rule\n");
                return 2;
            }
            if (!elfo_audit_config_disable_rule(&audit_cfg, argv[i + 1])) {
                fprintf(stderr, "Too many disabled rules or invalid rule ID: %s\n", argv[i + 1]);
                return 2;
            }
            audit_mode = true;
            i++;
        } else if (strcmp(argv[i], "--text") == 0 && cmd == CMD_TUI) {
            text_fallback = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        } else if (cmd == CMD_LINK) {
            if (link_path_count >= ELFO_LINK_MAX_INPUTS) {
                fprintf(stderr, "Too many input files for 'link' (max %u)\n", ELFO_LINK_MAX_INPUTS);
                return 2;
            }
            link_paths[link_path_count++] = argv[i];
        } else if (!path) {
            path = argv[i];
        } else {
            fprintf(stderr, "Unexpected extra argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (strict_mode && !explicit_fail_on && cmd != CMD_LINK) {
        audit_cfg.fail_threshold = (audit_cfg.min_severity > ELFO_AUDIT_SEV_LOW)
                                   ? audit_cfg.min_severity
                                   : ELFO_AUDIT_SEV_LOW;
    }

    if (cmd == CMD_TUI) {
        return elfo_tui_run(path, text_fallback);
    }

    if (cmd == CMD_LINK) {
        if (link_path_count == 0u) {
            fprintf(stderr, "Missing input .o or .a files for 'link'.\n");
            print_usage(stderr);
            return 2;
        }

        uint8_t *bufs[ELFO_LINK_MAX_INPUTS];
        ElfoLinkInput link_inputs[ELFO_LINK_MAX_INPUTS];
        memset(bufs, 0, sizeof(bufs));
        memset(link_inputs, 0, sizeof(link_inputs));

        for (size_t k = 0u; k < link_path_count; k++) {
            uint64_t fsz = 0ULL;
            ElfoStatus io_st = elfo_file_query_size(link_paths[k], &fsz);
            if (io_st != ELFO_OK) {
                fprintf(stderr, "Error reading '%s': %s\n", link_paths[k], elfo_status_str(io_st));
                for (size_t f = 0u; f < k; f++) free(bufs[f]);
                return 2;
            }
            if (fsz > ELFO_CLI_MAX_FILE_BYTES) {
                fprintf(stderr, "Error reading '%s': size %llu exceeds CLI limit (%llu bytes)\n",
                        link_paths[k], (unsigned long long)fsz,
                        (unsigned long long)ELFO_CLI_MAX_FILE_BYTES);
                for (size_t f = 0u; f < k; f++) free(bufs[f]);
                return 2;
            }
            size_t alloc_sz = (fsz > 0ULL) ? (size_t)fsz : 1u;
            bufs[k] = (uint8_t *)malloc(alloc_sz);
            if (!bufs[k]) {
                fprintf(stderr, "Out of memory allocating %zu bytes for '%s'\n", alloc_sz, link_paths[k]);
                for (size_t f = 0u; f < k; f++) free(bufs[f]);
                return 2;
            }
            size_t nread = 0u;
            io_st = elfo_file_read_bounded(link_paths[k], bufs[k], alloc_sz, &nread, NULL);
            if (io_st != ELFO_OK) {
                fprintf(stderr, "Error loading '%s': %s\n", link_paths[k], elfo_status_str(io_st));
                for (size_t f = 0u; f <= k; f++) free(bufs[f]);
                return 2;
            }
            link_inputs[k].path = link_paths[k];
            (void)elfo_buf_init(&link_inputs[k].buf, bufs[k], nread);
        }

        static ElfoLinkGraph link_graph;
        static ElfoLinkDiagnostic link_diags[256];
        ElfoLinkReport link_rep;
        ElfoStatus lst = elfo_link_analyze(link_inputs, link_path_count, &link_cfg,
                                           &link_graph, &link_rep, link_diags, 256u);

        if (json_mode) {
            render_link_json(stdout, lst, &link_cfg, &link_graph, &link_rep);
        } else {
            render_link_text(stdout, lst, &link_cfg, &link_graph, &link_rep);
        }

        for (size_t k = 0u; k < link_path_count; k++) {
            free(bufs[k]);
        }
        return (link_rep.verdict == ELFO_LINK_VERDICT_FAIL) ? 1 : 0;
    }

    if (!path) {
        fprintf(stderr, "Missing ELF file path.\n");
        print_usage(stderr);
        return 2;
    }

    uint64_t file_size_u64 = 0ULL;
    ElfoStatus io_st = elfo_file_query_size(path, &file_size_u64);
    if (io_st != ELFO_OK) {
        fprintf(stderr, "Error reading '%s': %s\n", path, elfo_status_str(io_st));
        return 2;
    }
    if (file_size_u64 > ELFO_CLI_MAX_FILE_BYTES) {
        fprintf(stderr, "Error reading '%s': size %llu exceeds CLI limit (%llu bytes)\n",
                path, (unsigned long long)file_size_u64,
                (unsigned long long)ELFO_CLI_MAX_FILE_BYTES);
        return 2;
    }

    size_t alloc_size = (file_size_u64 > 0ULL) ? (size_t)file_size_u64 : 1u;
    uint8_t *file_buf = (uint8_t *)malloc(alloc_size);
    if (!file_buf) {
        fprintf(stderr, "Out of memory allocating %zu bytes for '%s'\n", alloc_size, path);
        return 2;
    }

    size_t bytes_read = 0u;
    io_st = elfo_file_read_bounded(path, file_buf, alloc_size, &bytes_read, NULL);
    if (io_st != ELFO_OK) {
        fprintf(stderr, "Error loading '%s': %s\n", path, elfo_status_str(io_st));
        free(file_buf);
        return 2;
    }

    ElfoBuffer buf;
    (void)elfo_buf_init(&buf, file_buf, bytes_read);

    static ElfoPhdr phdrs[ELFO_CLI_MAX_PHDRS];
    static ElfoShdr shdrs[ELFO_CLI_MAX_SHDRS];
    static ElfoSym syms[ELFO_CLI_MAX_SYMS];
    static ElfoReloc relocs[ELFO_CLI_MAX_RELOCS];
    ElfoFinding findings_storage[ELFO_CLI_MAX_FINDINGS];
    ElfoFindingList findings;
    elfo_findings_init(&findings, findings_storage, ELFO_CLI_MAX_FINDINGS);

    ElfoHeader hdr;
    ElfoProgramSummary summary;
    ElfoSectionSummary sec_summary;
    ElfoSymbolSummary sym_summary;
    size_t phdr_count = 0u;
    size_t shdr_count = 0u;
    size_t sym_count = 0u;
    size_t reloc_count = 0u;

    ElfoStatus st = elfo_inspect_complete(&buf, &hdr, phdrs, ELFO_CLI_MAX_PHDRS,
                                          &phdr_count, &summary,
                                          shdrs, ELFO_CLI_MAX_SHDRS,
                                          &shdr_count, &sec_summary,
                                          syms, ELFO_CLI_MAX_SYMS, &sym_count,
                                          relocs, ELFO_CLI_MAX_RELOCS, &reloc_count,
                                          &sym_summary, &findings);
    bool header_decoded = (bytes_read >= ELFO_EHDR64_SIZE) &&
                          (hdr.ei_magic[0] == 0x7Fu) &&
                          (hdr.ei_magic[1] == (uint8_t)'E') &&
                          (hdr.ei_magic[2] == (uint8_t)'L') &&
                          (hdr.ei_magic[3] == (uint8_t)'F') &&
                          (hdr.ei_class == ELFO_ELFCLASS64) &&
                          (hdr.ei_data == ELFO_ELFDATA2LSB);

    static ElfoAuditFinding audit_storage[ELFO_CLI_MAX_AUDIT];
    ElfoAuditReport audit_rep;
    memset(&audit_rep, 0, sizeof(audit_rep));
    if (audit_mode) {
        ElfoAuditInput ain;
        memset(&ain, 0, sizeof(ain));
        ain.buf = &buf;
        ain.hdr = &hdr;
        ain.header_decoded = header_decoded;
        ain.phdrs = phdrs;
        ain.phdr_count = phdr_count;
        ain.prog_summary = &summary;
        ain.shdrs = shdrs;
        ain.shdr_count = shdr_count;
        ain.sec_summary = &sec_summary;
        ain.syms = syms;
        ain.sym_count = sym_count;
        ain.relocs = relocs;
        ain.reloc_count = reloc_count;
        ain.sym_summary = &sym_summary;
        ain.parse_findings = &findings;
        ain.parse_status = st;
        (void)elfo_run_security_audit(&ain, &audit_cfg, &audit_rep,
                                      audit_storage, ELFO_CLI_MAX_AUDIT);
    }

    if (cmd == CMD_AUDIT) {
        if (json_mode) {
            render_audit_standalone_json(stdout, path, bytes_read, st, &audit_cfg, &audit_rep);
        } else {
            fprintf(stdout, "ELFoscope v%s — %s (%zu bytes)\n",
                    ELFOSCOPE_VERSION_STRING, path, bytes_read);
            fprintf(stdout, "Status : %s\n", elfo_status_str(st));
            render_audit_text(stdout, &audit_cfg, &audit_rep);
        }
    } else if (json_mode) {
        render_json(stdout, path, bytes_read, st, header_decoded, &hdr,
                    phdrs, phdr_count, &summary, shdrs, shdr_count, &sec_summary,
                    syms, sym_count, relocs, reloc_count, &sym_summary, &findings,
                    audit_mode, &audit_cfg, &audit_rep);
    } else {
        render_text(stdout, cmd, path, bytes_read, st, header_decoded, &hdr,
                    phdrs, phdr_count, &summary, shdrs, shdr_count, &sec_summary,
                    syms, sym_count, relocs, reloc_count, &sym_summary, &findings,
                    audit_mode, &audit_cfg, &audit_rep);
    }

    free(file_buf);

    if (cmd == CMD_AUDIT) {
        return (st != ELFO_OK || audit_rep.verdict == ELFO_AUDIT_VERDICT_FAIL) ? 1 : 0;
    }
    if (audit_mode) {
        if (st != ELFO_OK || audit_rep.verdict == ELFO_AUDIT_VERDICT_FAIL ||
            findings.error_count > 0u || findings.security_count > 0u) {
            return 1;
        }
        return 0;
    }
    if (st != ELFO_OK || findings.error_count > 0u || findings.security_count > 0u) {
        return 1;
    }
    return 0;
}
