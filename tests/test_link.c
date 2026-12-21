#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (cond) {                                                   \
            g_pass++;                                                 \
        } else {                                                      \
            g_fail++;                                                 \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        }                                                             \
    } while (0)

#define FIXTURE_BUF_CAP (128u * 1024u)

static bool load_fixture(const char *dir,
                         const char *name,
                         uint8_t *buf,
                         size_t cap,
                         ElfoLinkInput *out_inp,
                         char *path_buf,
                         size_t path_cap) {
    snprintf(path_buf, path_cap, "%s/%s", dir, name);
    size_t sz = 0u;
    ElfoStatus st = elfo_file_read_bounded(path_buf, buf, cap, &sz, NULL);
    if (st != ELFO_OK) {
        fprintf(stderr, "Fixture load failed '%s': %s\n", path_buf, elfo_status_str(st));
        return false;
    }
    out_inp->path = path_buf;
    return elfo_buf_init(&out_inp->buf, buf, sz) == ELFO_OK;
}

static bool has_diag_code(const ElfoLinkReport *rep, const char *code) {
    for (size_t i = 0u; i < rep->count; i++) {
        if (strcmp(rep->items[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

static bool has_diag_sev_code(const ElfoLinkReport *rep, ElfoLinkSeverity sev, const char *code) {
    for (size_t i = 0u; i < rep->count; i++) {
        if (rep->items[i].severity == sev && strcmp(rep->items[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

static bool has_diag_code_sym(const ElfoLinkReport *rep, const char *code, const char *sym) {
    for (size_t i = 0u; i < rep->count; i++) {
        if (strcmp(rep->items[i].code, code) == 0 &&
            strcmp(rep->items[i].symbol, sym) == 0) {
            return true;
        }
    }
    return false;
}

static const ElfoLinkSymbol *find_sym(const ElfoLinkGraph *graph, const char *name) {
    for (size_t i = 0u; i < graph->symbol_count; i++) {
        if (strcmp(graph->symbols[i].name, name) == 0) {
            return &graph->symbols[i];
        }
    }
    return NULL;
}

static int find_topo_pos(const ElfoLinkGraph *graph, const char *substr) {
    for (size_t i = 0u; i < graph->topo_count; i++) {
        uint32_t oidx = graph->topo_order[i];
        if (strstr(graph->objects[oidx].display_name, substr) != NULL) {
            return (int)i;
        }
    }
    return -1;
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, uint64_t v) {
    for (size_t i = 0u; i < 8u; i++) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void wr_ar_hdr(uint8_t *p, const char *name16, size_t payload_sz) {
    char hdr[61];
    snprintf(hdr, sizeof(hdr), "%-16.16s%-12s%-6s%-6s%-8s%-10zu`\n",
             name16, "0", "0", "0", "100644", payload_sz);
    memcpy(p, hdr, 60u);
}

static size_t build_synthetic_reloc_obj(uint8_t *img, size_t cap) {
    if (cap < 2048u) return 0u;
    memset(img, 0, 2048u);
    const char shstr[] = "\0.text\0.data\0.note.GNU-stack\0.symtab\0.strtab\0.rela.text\0.rela.data\0.shstrtab\0";
    const char strtab[] = "\0_start\0ext_sym\0";

    memcpy(img + 0x200u, shstr, sizeof(shstr));
    memcpy(img + 0x300u, strtab, sizeof(strtab));
    img[0x40u] = 0xc3u;

    /* Symtab (3 entries) at 0x380 */
    wr32(img + 0x380u + 24u + 0u, 1u);
    img[0x380u + 24u + 4u] = (uint8_t)((ELFO_STB_GLOBAL << 4) | ELFO_STT_FUNC);
    wr16(img + 0x380u + 24u + 6u, 1u);
    wr64(img + 0x380u + 24u + 16u, 4ULL);

    wr32(img + 0x380u + 48u + 0u, 8u);
    img[0x380u + 48u + 4u] = (uint8_t)((ELFO_STB_GLOBAL << 4) | ELFO_STT_NOTYPE);
    wr16(img + 0x380u + 48u + 6u, ELFO_SHN_UNDEF);

    /* .rela.text (2 entries) at 0x400:
     * 0: R_X86_64_PC32 with 64-bit overflowing addend 0x100000000
     * 1: R_X86_64_64 at r_offset=0x1E (exceeds .text size 0x20) -> OOB
     */
    wr64(img + 0x400u + 0u, 4ULL);
    wr64(img + 0x400u + 8u, (2ULL << 32) | ELFO_R_X86_64_PC32);
    wr64(img + 0x400u + 16u, 0x100000000ULL);

    wr64(img + 0x400u + 24u, 0x1EULL);
    wr64(img + 0x400u + 32u, (2ULL << 32) | ELFO_R_X86_64_64);
    wr64(img + 0x400u + 40u, 0ULL);

    /* .rela.data (1 entry) at 0x450: R_X86_64_64 at unaligned r_offset=1 in .data */
    wr64(img + 0x450u + 0u, 1ULL);
    wr64(img + 0x450u + 8u, (1ULL << 32) | ELFO_R_X86_64_64);
    wr64(img + 0x450u + 16u, 0ULL);

    /* Ehdr */
    img[0] = 0x7Fu; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = ELFO_ELFCLASS64; img[5] = ELFO_ELFDATA2LSB; img[6] = 1u;
    wr16(img + 16u, ELFO_ET_REL);
    wr16(img + 18u, ELFO_EM_X86_64);
    wr32(img + 20u, 1u);
    wr64(img + 40u, 0x500ULL);
    wr16(img + 52u, ELFO_EHDR64_SIZE);
    wr16(img + 58u, ELFO_SHDR64_SIZE);
    wr16(img + 60u, 9u);
    wr16(img + 62u, 8u);

    uint8_t *sh = img + 0x500u;
    /* 1: .text (32B) */
    wr32(sh + 64u * 1u + 0u, 1u);
    wr32(sh + 64u * 1u + 4u, ELFO_SHT_PROGBITS);
    wr64(sh + 64u * 1u + 8u, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR);
    wr64(sh + 64u * 1u + 24u, 0x40ULL);
    wr64(sh + 64u * 1u + 32u, 0x20ULL);
    wr64(sh + 64u * 1u + 48u, 16ULL);
    /* 2: .data (16B) */
    wr32(sh + 64u * 2u + 0u, 7u);
    wr32(sh + 64u * 2u + 4u, ELFO_SHT_PROGBITS);
    wr64(sh + 64u * 2u + 8u, ELFO_SHF_ALLOC | ELFO_SHF_WRITE);
    wr64(sh + 64u * 2u + 24u, 0x60ULL);
    wr64(sh + 64u * 2u + 32u, 0x10ULL);
    wr64(sh + 64u * 2u + 48u, 8ULL);
    /* 3: .note.GNU-stack */
    wr32(sh + 64u * 3u + 0u, 13u);
    wr32(sh + 64u * 3u + 4u, ELFO_SHT_PROGBITS);
    wr64(sh + 64u * 3u + 24u, 0x70ULL);
    wr64(sh + 64u * 3u + 48u, 1ULL);
    /* 4: .symtab */
    wr32(sh + 64u * 4u + 0u, 29u);
    wr32(sh + 64u * 4u + 4u, ELFO_SHT_SYMTAB);
    wr64(sh + 64u * 4u + 24u, 0x380ULL);
    wr64(sh + 64u * 4u + 32u, 72ULL);
    wr32(sh + 64u * 4u + 40u, 5u);
    wr32(sh + 64u * 4u + 44u, 1u);
    wr64(sh + 64u * 4u + 48u, 8ULL);
    wr64(sh + 64u * 4u + 56u, 24ULL);
    /* 5: .strtab */
    wr32(sh + 64u * 5u + 0u, 37u);
    wr32(sh + 64u * 5u + 4u, ELFO_SHT_STRTAB);
    wr64(sh + 64u * 5u + 24u, 0x300ULL);
    wr64(sh + 64u * 5u + 32u, sizeof(strtab));
    wr64(sh + 64u * 5u + 48u, 1ULL);
    /* 6: .rela.text */
    wr32(sh + 64u * 6u + 0u, 45u);
    wr32(sh + 64u * 6u + 4u, ELFO_SHT_RELA);
    wr64(sh + 64u * 6u + 8u, ELFO_SHF_INFO_LINK);
    wr64(sh + 64u * 6u + 24u, 0x400ULL);
    wr64(sh + 64u * 6u + 32u, 48ULL);
    wr32(sh + 64u * 6u + 40u, 4u);
    wr32(sh + 64u * 6u + 44u, 1u);
    wr64(sh + 64u * 6u + 48u, 8ULL);
    wr64(sh + 64u * 6u + 56u, 24ULL);
    /* 7: .rela.data */
    wr32(sh + 64u * 7u + 0u, 56u);
    wr32(sh + 64u * 7u + 4u, ELFO_SHT_RELA);
    wr64(sh + 64u * 7u + 8u, ELFO_SHF_INFO_LINK);
    wr64(sh + 64u * 7u + 24u, 0x450ULL);
    wr64(sh + 64u * 7u + 32u, 24ULL);
    wr32(sh + 64u * 7u + 40u, 4u);
    wr32(sh + 64u * 7u + 44u, 2u);
    wr64(sh + 64u * 7u + 48u, 8ULL);
    wr64(sh + 64u * 7u + 56u, 24ULL);
    /* 8: .shstrtab */
    wr32(sh + 64u * 8u + 0u, 67u);
    wr32(sh + 64u * 8u + 4u, ELFO_SHT_STRTAB);
    wr64(sh + 64u * 8u + 24u, 0x200ULL);
    wr64(sh + 64u * 8u + 32u, sizeof(shstr));
    wr64(sh + 64u * 8u + 48u, 1ULL);

    return 0x500u + 9u * 64u;
}

static size_t build_sym_et_rel(uint8_t *img, size_t cap,
                               uint16_t e_machine,
                               const char *sym_name,
                               uint8_t sym_bind, uint8_t sym_type,
                               uint16_t sym_shndx, uint64_t sym_val, uint64_t sym_sz,
                               const char *ref_name) {
    if (cap < 2048u) return 0u;
    memset(img, 0, 2048u);
    const char shstr[] = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
    memcpy(img + 0x180u, shstr, sizeof(shstr));

    char *str = (char *)(img + 0x200u);
    size_t soff = 1u;
    uint32_t s1_off = 0u, s2_off = 0u;
    if (sym_name && sym_name[0] != '\0') {
        size_t l = strlen(sym_name) + 1u;
        s1_off = (uint32_t)soff;
        memcpy(str + soff, sym_name, l);
        soff += l;
    }
    if (ref_name && ref_name[0] != '\0') {
        size_t l = strlen(ref_name) + 1u;
        s2_off = (uint32_t)soff;
        memcpy(str + soff, ref_name, l);
        soff += l;
    }

    uint32_t nsyms = 1u + ((sym_name && sym_name[0]) ? 1u : 0u) + ((ref_name && ref_name[0]) ? 1u : 0u);
    size_t cur_sym = 1u;
    if (sym_name && sym_name[0]) {
        uint8_t *se = img + 0x280u + cur_sym * 24u;
        wr32(se + 0u, s1_off);
        se[4] = (uint8_t)((sym_bind << 4) | (sym_type & 0x0Fu));
        wr16(se + 6u, sym_shndx);
        wr64(se + 8u, sym_val);
        wr64(se + 16u, sym_sz);
        cur_sym++;
    }
    if (ref_name && ref_name[0]) {
        uint8_t *se = img + 0x280u + cur_sym * 24u;
        wr32(se + 0u, s2_off);
        se[4] = (uint8_t)((ELFO_STB_GLOBAL << 4) | ELFO_STT_NOTYPE);
        wr16(se + 6u, ELFO_SHN_UNDEF);
    }

    img[0] = 0x7Fu; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = ELFO_ELFCLASS64; img[5] = ELFO_ELFDATA2LSB; img[6] = 1u;
    wr16(img + 16u, ELFO_ET_REL);
    wr16(img + 18u, e_machine);
    wr32(img + 20u, 1u);
    wr64(img + 40u, 0x300ULL);
    wr16(img + 52u, ELFO_EHDR64_SIZE);
    wr16(img + 58u, ELFO_SHDR64_SIZE);
    wr16(img + 60u, 5u);
    wr16(img + 62u, 4u);

    uint8_t *sh = img + 0x300u;
    /* 1: .text */
    wr32(sh + 64u * 1u + 0u, 1u);
    wr32(sh + 64u * 1u + 4u, ELFO_SHT_PROGBITS);
    wr64(sh + 64u * 1u + 8u, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR);
    wr64(sh + 64u * 1u + 24u, 0x40ULL);
    wr64(sh + 64u * 1u + 32u, 4ULL);
    wr64(sh + 64u * 1u + 48u, 16ULL);
    /* 2: .symtab */
    wr32(sh + 64u * 2u + 0u, 7u);
    wr32(sh + 64u * 2u + 4u, ELFO_SHT_SYMTAB);
    wr64(sh + 64u * 2u + 24u, 0x280ULL);
    wr64(sh + 64u * 2u + 32u, (uint64_t)nsyms * 24ULL);
    wr32(sh + 64u * 2u + 40u, 3u);
    wr32(sh + 64u * 2u + 44u, 1u);
    wr64(sh + 64u * 2u + 48u, 8ULL);
    wr64(sh + 64u * 2u + 56u, 24ULL);
    /* 3: .strtab */
    wr32(sh + 64u * 3u + 0u, 15u);
    wr32(sh + 64u * 3u + 4u, ELFO_SHT_STRTAB);
    wr64(sh + 64u * 3u + 24u, 0x200ULL);
    wr64(sh + 64u * 3u + 32u, (uint64_t)soff);
    wr64(sh + 64u * 3u + 48u, 1ULL);
    /* 4: .shstrtab */
    wr32(sh + 64u * 4u + 0u, 23u);
    wr32(sh + 64u * 4u + 4u, ELFO_SHT_STRTAB);
    wr64(sh + 64u * 4u + 24u, 0x180ULL);
    wr64(sh + 64u * 4u + 32u, sizeof(shstr));
    wr64(sh + 64u * 4u + 48u, 1ULL);

    return 0x300u + 5u * 64u;
}

int main(int argc, char **argv) {
    const char *fdir = (argc > 1 && argv[1][0] != '\0') ? argv[1] : "build/link_fixtures";

    static uint8_t b0[FIXTURE_BUF_CAP];
    static uint8_t b1[FIXTURE_BUF_CAP];
    static uint8_t b2[FIXTURE_BUF_CAP];
    static char p0[256], p1[256], p2[256];
    static ElfoLinkGraph graph;
    static ElfoLinkDiagnostic diags[256];
    ElfoLinkReport rep;
    ElfoLinkConfig cfg;

    /* 1. Valid multi-object + static archive (with SVR4 // longname + unused member) + topological order */
    {
        ElfoLinkInput inps[3];
        CHECK(load_fixture(fdir, "start_main.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load start_main.o");
        CHECK(load_fixture(fdir, "mid_logic.o", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load mid_logic.o");
        CHECK(load_fixture(fdir, "libmath.a", b2, sizeof(b2), &inps[2], p2, sizeof(p2)),
              "load libmath.a");

        elfo_link_config_init(&cfg);
        ElfoStatus st = elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u);
        CHECK(st == ELFO_OK, "valid multi-object + archive returns ELFO_OK");
        CHECK(rep.verdict == ELFO_LINK_VERDICT_READY, "valid link verdict is READY");
        CHECK(rep.error_count == 0u && rep.warn_count == 0u, "valid link has 0 errors and 0 warnings");
        CHECK(rep.entry_checked && rep.entry_found && rep.entry_obj_index == 0,
              "_start entry found in start_main.o");
        CHECK(rep.archive_count == 1u && rep.archive_members_total == 3u &&
              rep.archive_members_needed == 2u && rep.archive_members_unused == 1u,
              "libmath.a extracted 2 needed members and skipped 1 unused member");
        CHECK(graph.edge_count >= 3u && graph.cycle_count == 0u && !graph.topo_has_cycle,
              "dependency edges recorded with 0 cycles");

        bool saw_longname = false;
        bool saw_unused = false;
        for (size_t i = 0u; i < graph.object_count; i++) {
            if (strcmp(graph.objects[i].member_name, "leaf_add_very_long_member_name.o") == 0 &&
                graph.objects[i].archive_needed) {
                saw_longname = true;
            }
            if (strcmp(graph.objects[i].member_name, "unused_dead.o") == 0 &&
                !graph.objects[i].archive_needed) {
                saw_unused = true;
            }
        }
        CHECK(saw_longname, "SVR4 // longname member leaf_add_very_long_member_name.o decoded & needed");
        CHECK(saw_unused, "unused_dead.o marked unused in archive selection");

        int pos_start = find_topo_pos(&graph, "start_main.o");
        int pos_mid = find_topo_pos(&graph, "mid_logic.o");
        int pos_add = find_topo_pos(&graph, "leaf_add_very_long_member_name.o");
        int pos_mul = find_topo_pos(&graph, "leaf_mul.o");
        CHECK(pos_start >= 0 && pos_mid > pos_start && pos_add > pos_mid && pos_mul > pos_mid,
              "topological link order places start_main -> mid_logic -> archive leaves");
    }

    /* 2. Wrong static archive link order (libmath.a before start_main.o) */
    {
        ElfoLinkInput inps[3];
        CHECK(load_fixture(fdir, "libmath.a", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load libmath.a first");
        CHECK(load_fixture(fdir, "start_main.o", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load start_main.o");
        CHECK(load_fixture(fdir, "mid_logic.o", b2, sizeof(b2), &inps[2], p2, sizeof(p2)),
              "load mid_logic.o");

        elfo_link_config_init(&cfg);
        ElfoStatus st = elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u);
        CHECK(st == ELFO_OK, "wrong archive order completes analysis");
        CHECK(rep.verdict == ELFO_LINK_VERDICT_FAIL, "wrong archive order fails single-pass link");
        CHECK(rep.archive_order_issues >= 2u, "detected >= 2 archive order issues");
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-ORDER"), "ELFO-LNK-ARCHIVE-ORDER emitted");
        CHECK(graph.recommended_input_count == 3u && graph.recommended_input_order[2] == 0u,
              "recommended input order moves libmath.a after consumers");
    }

    /* 3. Weak override + remaining weak + SHN_COMMON multi-common merging */
    {
        ElfoLinkInput inps[3];
        CHECK(load_fixture(fdir, "weak_base.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load weak_base.o");
        CHECK(load_fixture(fdir, "weak_over.o", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load weak_over.o");
        CHECK(load_fixture(fdir, "weak_caller.o", b2, sizeof(b2), &inps[2], p2, sizeof(p2)),
              "load weak_caller.o");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "call_weak");
        ElfoStatus st = elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u);
        CHECK(st == ELFO_OK, "weak/common test completes");
        const ElfoLinkSymbol *s_hook = find_sym(&graph, "weak_hook");
        const ElfoLinkSymbol *s_only = find_sym(&graph, "only_weak");
        const ElfoLinkSymbol *s_comm = find_sym(&graph, "common_buf");
        CHECK(s_hook && s_hook->sym_class == ELFO_LSYM_WEAK_OVERRIDDEN && s_hook->provider_obj == 1,
              "weak_hook overridden by strong definition in weak_over.o");
        CHECK(s_only && s_only->sym_class == ELFO_LSYM_WEAK && s_only->provider_obj == 0,
              "only_weak remains weak in weak_base.o");
        CHECK(s_comm && s_comm->sym_class == ELFO_LSYM_MULTI_COMMON && s_comm->provider_size >= 32ULL,
              "common_buf merged across SHN_COMMON definitions with max size >= 32");
        CHECK(has_diag_code(&rep, "ELFO-LNK-WEAK-OVERRIDE") &&
              has_diag_code(&rep, "ELFO-LNK-MULTI-COMMON"),
              "weak override and multi-common diagnostics emitted");
    }

    /* 4. Unresolved symbol diagnostic */
    {
        ElfoLinkInput inps[1];
        CHECK(load_fixture(fdir, "undef_caller.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load undef_caller.o");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "undef_entry");
        (void)elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rep.verdict == ELFO_LINK_VERDICT_FAIL, "unresolved symbol yields FAIL");
        CHECK(rep.unresolved_symbol_count == 1u, "unresolved_symbol_count == 1");
        CHECK(has_diag_code_sym(&rep, "ELFO-LNK-UNRESOLVED", "missing_external_sym"),
              "ELFO-LNK-UNRESOLVED identifies missing_external_sym");
    }

    /* 5. Duplicate strong symbol diagnostic */
    {
        ElfoLinkInput inps[2];
        CHECK(load_fixture(fdir, "dup_a.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load dup_a.o");
        CHECK(load_fixture(fdir, "dup_b.o", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load dup_b.o");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "collide_fn");
        (void)elfo_link_analyze(inps, 2u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rep.verdict == ELFO_LINK_VERDICT_FAIL, "duplicate strong symbol yields FAIL");
        CHECK(rep.duplicate_strong_count == 1u, "duplicate_strong_count == 1");
        CHECK(has_diag_code_sym(&rep, "ELFO-LNK-DUP-SYMBOL", "collide_fn"),
              "ELFO-LNK-DUP-SYMBOL identifies collide_fn");
    }

    /* 6. Circular static archive cycle (libcyc_a.a <-> libcyc_b.a) */
    {
        ElfoLinkInput inps[3];
        CHECK(load_fixture(fdir, "cyc_entry.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load cyc_entry.o");
        CHECK(load_fixture(fdir, "libcyc_a.a", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load libcyc_a.a");
        CHECK(load_fixture(fdir, "libcyc_b.a", b2, sizeof(b2), &inps[2], p2, sizeof(p2)),
              "load libcyc_b.a");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "cyc_entry");
        (void)elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rep.verdict == ELFO_LINK_VERDICT_FAIL, "archive cycle yields FAIL");
        CHECK(graph.cycle_count >= 1u && graph.topo_has_cycle, "archive cycle detected in graph");
        bool saw_arch_cycle = false;
        for (size_t c = 0u; c < graph.cycle_count; c++) {
            if (graph.cycles[c].crosses_archive_boundary) {
                saw_arch_cycle = true;
            }
        }
        CHECK(saw_arch_cycle, "cycle flagged as crossing static archive boundary");
        CHECK(has_diag_sev_code(&rep, ELFO_LINK_SEV_ERROR, "ELFO-LNK-CYCLE"),
              "ELFO-LNK-CYCLE emitted with ERROR severity");
    }

    /* 7. Object-to-object (.o <-> .o) cycle (WARN, FAIL only under --strict) */
    {
        ElfoLinkInput inps[2];
        CHECK(load_fixture(fdir, "obj_cyc_a.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load obj_cyc_a.o");
        CHECK(load_fixture(fdir, "obj_cyc_b.o", b1, sizeof(b1), &inps[1], p1, sizeof(p1)),
              "load obj_cyc_b.o");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "obj_cyc_a");
        (void)elfo_link_analyze(inps, 2u, &cfg, &graph, &rep, diags, 256u);
        CHECK(graph.cycle_count >= 1u && !graph.cycles[0].crosses_archive_boundary,
              "object-only cycle detected without archive boundary flag");
        CHECK(has_diag_sev_code(&rep, ELFO_LINK_SEV_WARN, "ELFO-LNK-CYCLE"),
              "object-only cycle emits WARN ELFO-LNK-CYCLE");
        CHECK(rep.verdict == ELFO_LINK_VERDICT_WARN, "object-only cycle yields WARN in non-strict mode");

        cfg.strict = true;
        (void)elfo_link_analyze(inps, 2u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rep.verdict == ELFO_LINK_VERDICT_FAIL, "object-only cycle yields FAIL under --strict");
    }

    /* 8. Real -fno-pic relocation constraint analysis (R_X86_64_32 + PC32 external + TEXTREL risk) */
    {
        ElfoLinkInput inps[1];
        CHECK(load_fixture(fdir, "nopic_test.o", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load nopic_test.o");

        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "addr_ext");
        (void)elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rep.reloc_stats.non_pic_reloc_count > 0u, "non-PIC reloc count > 0 on -fno-pic .o");
        CHECK(rep.reloc_stats.textrel_risk_count > 0u, "TEXTREL risk count > 0 on R_X86_64_32 in .text");
        CHECK(has_diag_code(&rep, "ELFO-LNK-RELOC-NONPIC"), "ELFO-LNK-RELOC-NONPIC emitted");
        CHECK(has_diag_code(&rep, "ELFO-LNK-TEXTREL-RISK"), "ELFO-LNK-TEXTREL-RISK emitted");
        CHECK(has_diag_code(&rep, "ELFO-LNK-RELOC-PC32-EXT"), "ELFO-LNK-RELOC-PC32-EXT emitted");
    }

    /* 9. Negative tests: malformed/truncated ar, bad member, thin ar, synthetic reloc hazards */
    {
        /* 9a. Truncated ar header */
        uint8_t trunc_ar[24];
        memcpy(trunc_ar, "!<arch>\npartial_hdr", 19u);
        ElfoLinkInput inp;
        inp.path = "trunc.a";
        (void)elfo_buf_init(&inp.buf, trunc_ar, 19u);
        elfo_link_config_init(&cfg);
        cfg.check_entry = false;
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_TRUNCATED,
              "truncated ar header returns ELFO_ERR_TRUNCATED");
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-TRUNCATED"),
              "truncated ar emits ELFO-LNK-ARCHIVE-TRUNCATED");

        /* 9b. Bad ar_fmag */
        uint8_t bad_fmag[72];
        memcpy(bad_fmag, "!<arch>\n", 8u);
        wr_ar_hdr(bad_fmag + 8u, "foo.o/", 4u);
        bad_fmag[8u + 58u] = 'X';
        (void)elfo_buf_init(&inp.buf, bad_fmag, 68u);
        inp.path = "badfmag.a";
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_ARCHIVE,
              "bad ar_fmag returns ELFO_ERR_BAD_ARCHIVE");
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-BAD"), "bad ar_fmag emits ELFO-LNK-ARCHIVE-BAD");

        /* 9c. Truncated member payload */
        uint8_t trunc_pay[80];
        memcpy(trunc_pay, "!<arch>\n", 8u);
        wr_ar_hdr(trunc_pay + 8u, "foo.o/", 5000u);
        (void)elfo_buf_init(&inp.buf, trunc_pay, 76u);
        inp.path = "truncpay.a";
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_TRUNCATED,
              "truncated ar payload returns ELFO_ERR_TRUNCATED");
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-TRUNCATED"),
              "truncated ar payload emits ELFO-LNK-ARCHIVE-TRUNCATED");

        /* 9d. Thin archive */
        uint8_t thin_ar[16];
        memcpy(thin_ar, "!<thin>\n", 8u);
        (void)elfo_buf_init(&inp.buf, thin_ar, 8u);
        inp.path = "thin.a";
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_ARCHIVE,
              "thin ar returns ELFO_ERR_BAD_ARCHIVE");
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-THIN"), "thin ar emits ELFO-LNK-ARCHIVE-THIN");

        /* 9e. Empty archive */
        uint8_t empty_ar[8];
        memcpy(empty_ar, "!<arch>\n", 8u);
        (void)elfo_buf_init(&inp.buf, empty_ar, 8u);
        inp.path = "empty.a";
        (void)elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(has_diag_code(&rep, "ELFO-LNK-ARCHIVE-EMPTY"), "empty ar emits ELFO-LNK-ARCHIVE-EMPTY");

        /* 9f. Bad archive member (non-ELF bytes inside valid ar wrapper) */
        uint8_t bad_mem[80];
        memcpy(bad_mem, "!<arch>\n", 8u);
        wr_ar_hdr(bad_mem + 8u, "junk.o/", 8u);
        memcpy(bad_mem + 68u, "NOT_ELF!", 8u);
        (void)elfo_buf_init(&inp.buf, bad_mem, 76u);
        inp.path = "badmem.a";
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) != ELFO_OK,
              "non-ELF ar member rejected");
        CHECK(has_diag_code(&rep, "ELFO-LNK-BAD-INPUT"), "non-ELF ar member emits ELFO-LNK-BAD-INPUT");

        /* 9g. Non-ET_REL (ET_EXEC) rejected */
        CHECK(load_fixture("tests/fixtures", "real_exec.elf", b0, sizeof(b0), &inp, p0, sizeof(p0)),
              "load real_exec.elf");
        CHECK(elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_HEADER,
              "ET_EXEC rejected by linker analyzer");
        CHECK(has_diag_code(&rep, "ELFO-LNK-NOT-REL"), "ET_EXEC emits ELFO-LNK-NOT-REL");

        /* 9h. Synthetic ET_REL with OOB reloc + signed32 addend + unaligned data reloc */
        static uint8_t syn[2048];
        size_t syn_sz = build_synthetic_reloc_obj(syn, sizeof(syn));
        CHECK(syn_sz > 0u, "build synthetic reloc hazard ET_REL");
        inp.path = "hazard.o";
        (void)elfo_buf_init(&inp.buf, syn, syn_sz);
        cfg.check_entry = true;
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "_start");
        (void)elfo_link_analyze(&inp, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(has_diag_code(&rep, "ELFO-LNK-RELOC-OOB"), "OOB reloc detected");
        CHECK(has_diag_code(&rep, "ELFO-LNK-RELOC-ADDEND32"), "signed 32-bit addend overflow detected");
        CHECK(has_diag_code(&rep, "ELFO-LNK-RELOC-ALIGN"), "unaligned .data reloc detected");
    }

    /* 10. Audit edge cases: SHN_COMMON before strong/weak, --entry in .a, bad align, ar BSD/SVR4/pad/overflow */
    {
        static uint8_t s0[2048], s1[2048], s2[2048];
        size_t z0 = build_sym_et_rel(s0, sizeof(s0), ELFO_EM_X86_64,
                                     "g_buf", ELFO_STB_GLOBAL, ELFO_STT_OBJECT,
                                     ELFO_SHN_COMMON, 8ULL, 16ULL, "_start");
        size_t z1 = build_sym_et_rel(s1, sizeof(s1), ELFO_EM_X86_64,
                                     "g_buf", ELFO_STB_GLOBAL, ELFO_STT_OBJECT,
                                     1u, 0ULL, 16ULL, NULL);
        size_t z2 = build_sym_et_rel(s2, sizeof(s2), ELFO_EM_X86_64,
                                     "_start", ELFO_STB_GLOBAL, ELFO_STT_FUNC,
                                     1u, 0ULL, 4ULL, "g_buf");
        ElfoLinkInput inps[3];
        memset(inps, 0, sizeof(inps));
        inps[0].path = "common_first.o"; (void)elfo_buf_init(&inps[0].buf, s0, z0);
        inps[1].path = "strong_second.o"; (void)elfo_buf_init(&inps[1].buf, s1, z1);
        inps[2].path = "entry_user.o"; (void)elfo_buf_init(&inps[2].buf, s2, z2);
        elfo_link_config_init(&cfg);
        CHECK(elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u) == ELFO_OK &&
              rep.verdict == ELFO_LINK_VERDICT_READY,
              "SHN_COMMON before strong def resolves READY");
        const ElfoLinkSymbol *gb = find_sym(&graph, "g_buf");
        CHECK(gb && gb->sym_class == ELFO_LSYM_STRONG && gb->provider_obj == 1,
              "SHN_COMMON overridden by strong def sets provider_obj to strong_second.o");
        CHECK(has_diag_code(&rep, "ELFO-LNK-COMMON-OVERRIDE"),
              "SHN_COMMON overridden emits ELFO-LNK-COMMON-OVERRIDE");
        bool edge_to_strong = false;
        for (size_t e = 0u; e < graph.edge_count; e++) {
            if (strcmp(graph.edges[e].symbol, "g_buf") == 0 && graph.edges[e].provider_obj == 1u) {
                edge_to_strong = true;
            }
        }
        CHECK(edge_to_strong, "Pass 3 edge points to strong_second.o instead of common_first.o");

        /* SHN_COMMON before weak def */
        size_t zw = build_sym_et_rel(s1, sizeof(s1), ELFO_EM_X86_64,
                                     "g_buf", ELFO_STB_WEAK, ELFO_STT_OBJECT,
                                     1u, 0ULL, 16ULL, NULL);
        inps[1].path = "weak_second.o"; (void)elfo_buf_init(&inps[1].buf, s1, zw);
        CHECK(elfo_link_analyze(inps, 3u, &cfg, &graph, &rep, diags, 256u) == ELFO_OK,
              "SHN_COMMON before weak def analyzes cleanly");
        gb = find_sym(&graph, "g_buf");
        CHECK(gb && gb->sym_class == ELFO_LSYM_WEAK && gb->provider_obj == 1,
              "SHN_COMMON before weak def assigns provider_obj to weak_second.o");

        /* Invalid SHN_COMMON alignment (non-pow2 = 3) */
        size_t zb = build_sym_et_rel(s0, sizeof(s0), ELFO_EM_X86_64,
                                     "bad_comm", ELFO_STB_GLOBAL, ELFO_STT_OBJECT,
                                     ELFO_SHN_COMMON, 3ULL, 16ULL, NULL);
        inps[0].path = "bad_comm.o"; (void)elfo_buf_init(&inps[0].buf, s0, zb);
        cfg.check_entry = false;
        (void)elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(has_diag_code(&rep, "ELFO-LNK-COMMON-ALIGN"),
              "Invalid non-pow2 SHN_COMMON alignment emits ELFO-LNK-COMMON-ALIGN");

        /* --entry satisfied directly by static archive libmath.a (no .o consumer) */
        CHECK(load_fixture(fdir, "libmath.a", b0, sizeof(b0), &inps[0], p0, sizeof(p0)),
              "load libmath.a for --entry archive test");
        elfo_link_config_init(&cfg);
        snprintf(cfg.entry_symbol, sizeof(cfg.entry_symbol), "add_fast");
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_OK &&
              rep.verdict == ELFO_LINK_VERDICT_READY &&
              rep.archive_order_issues == 0u &&
              !has_diag_code(&rep, "ELFO-LNK-ARCHIVE-ORDER"),
              "--entry in static archive produces READY with 0 false archive-order errors");

        /* Odd-sized ar member padding + BSD #1/<len> ANSI sanitization */
        static uint8_t bsd_ar[4096];
        size_t od_sz = build_sym_et_rel(s0, sizeof(s0), ELFO_EM_X86_64,
                                        "m1_fn", ELFO_STB_GLOBAL, ELFO_STT_FUNC,
                                        1u, 0ULL, 4ULL, NULL);
        /* Force odd ELF size (+1 trailing zero byte) */
        size_t odd_len = od_sz + 1u;
        const char *bsd_name = "evil\x1b[31m_long_bsd.o";
        size_t bname_len = strlen(bsd_name);
        size_t ev_sz = build_sym_et_rel(s1, sizeof(s1), ELFO_EM_X86_64,
                                        "m2_fn", ELFO_STB_GLOBAL, ELFO_STT_FUNC,
                                        1u, 0ULL, 4ULL, NULL);
        memcpy(bsd_ar, "!<arch>\n", 8u);
        size_t pos = 8u;
        wr_ar_hdr(bsd_ar + pos, "m1.o/", odd_len); pos += 60u;
        memcpy(bsd_ar + pos, s0, od_sz); bsd_ar[pos + od_sz] = 0u; pos += odd_len;
        bsd_ar[pos++] = '\n'; /* 2-byte alignment padding after odd-sized member */
        char tag[17];
        snprintf(tag, sizeof(tag), "#1/%zu", bname_len);
        wr_ar_hdr(bsd_ar + pos, tag, bname_len + ev_sz); pos += 60u;
        memcpy(bsd_ar + pos, bsd_name, bname_len); pos += bname_len;
        memcpy(bsd_ar + pos, s1, ev_sz); pos += ev_sz;

        inps[0].path = "bsd_pad.a"; (void)elfo_buf_init(&inps[0].buf, bsd_ar, pos);
        cfg.check_entry = false;
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_OK &&
              graph.object_count == 2u &&
              strchr(graph.objects[1].member_name, 0x1b) == NULL &&
              strstr(graph.objects[1].member_name, ".[31m_long_bsd.o") != NULL,
              "odd ar padding + BSD #1/<len> name ANSI escape sanitized to '.'");

        /* Malformed BSD #1/ overflow, SVR4 /9999 OOB, trailing slash ar_size, wrong e_machine */
        wr_ar_hdr(bsd_ar + 8u, "#1/5000", 8u);
        (void)elfo_buf_init(&inps[0].buf, bsd_ar, 80u);
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_ARCHIVE,
              "BSD #1/<len> > payload size returns ELFO_ERR_BAD_ARCHIVE");

        wr_ar_hdr(bsd_ar + 8u, "/9999", 8u);
        (void)elfo_buf_init(&inps[0].buf, bsd_ar, 80u);
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_ARCHIVE,
              "SVR4 /9999 missing/OOB longname returns ELFO_ERR_BAD_ARCHIVE");

        wr_ar_hdr(bsd_ar + 8u, "m1.o/", 8u);
        memcpy(bsd_ar + 8u + 48u, "8/        ", 10u);
        (void)elfo_buf_init(&inps[0].buf, bsd_ar, 80u);
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_BAD_ARCHIVE,
              "ar_size containing '/' rejected with ELFO_ERR_BAD_ARCHIVE");

        size_t zbad = build_sym_et_rel(s0, sizeof(s0), 3u /* EM_386 */,
                                       "_start", ELFO_STB_GLOBAL, ELFO_STT_FUNC, 1u, 0ULL, 4ULL, NULL);
        inps[0].path = "i386.o"; (void)elfo_buf_init(&inps[0].buf, s0, zbad);
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_UNSUPPORTED_MACHINE,
              "non-x86_64 ET_REL rejected cleanly");

        (void)elfo_buf_init(&inps[0].buf, s0, 0u);
        CHECK(elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u) == ELFO_ERR_TRUNCATED,
              "0-byte input returns ELFO_ERR_TRUNCATED");

        /* Checked add overflow in r_offset == UINT64_MAX - 1 */
        static uint8_t syn2[2048];
        size_t zov = build_synthetic_reloc_obj(syn2, sizeof(syn2));
        wr64(syn2 + 0x400u + 24u, UINT64_MAX - 1ULL);
        inps[0].path = "rov.o"; (void)elfo_buf_init(&inps[0].buf, syn2, zov);
        ElfoStatus rov_st = elfo_link_analyze(inps, 1u, &cfg, &graph, &rep, diags, 256u);
        CHECK(rov_st != ELFO_OK || has_diag_code(&rep, "ELFO-LNK-RELOC-OOB"),
              "r_offset near UINT64_MAX overflow safely rejected without wrap");
    }

    if (g_fail > 0) {
        printf("test_link: %d PASSED, %d FAILED\n", g_pass, g_fail);
        return 1;
    }
    printf("test_link: ALL PASS (%d checks)\n", g_pass);
    return 0;
}
