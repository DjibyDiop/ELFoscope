#include "elfoscope.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static bool ascii_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool aud_is_pow2_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

static bool aud_ranges_overlap_u64(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return (a0 < b1) && (b0 < a1);
}

static bool aud_range_covered_by_relro(const ElfoPhdr *phdrs,
                                       size_t phdr_count,
                                       uint64_t va_start,
                                       uint64_t va_size) {
    uint64_t va_end = 0ULL;
    if (va_size == 0ULL || !elfo_checked_add_u64(va_start, va_size, &va_end)) {
        return false;
    }
    for (size_t i = 0u; i < phdr_count; i++) {
        if (phdrs[i].p_type != ELFO_PT_GNU_RELRO) {
            continue;
        }
        uint64_t r_end = 0ULL;
        if (!elfo_checked_add_u64(phdrs[i].p_vaddr, phdrs[i].p_memsz, &r_end)) {
            continue;
        }
        if (va_start >= phdrs[i].p_vaddr && va_end <= r_end) {
            return true;
        }
    }
    return false;
}

void elfo_audit_config_init(ElfoAuditConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->min_severity = ELFO_AUDIT_SEV_INFO;
    cfg->fail_threshold = ELFO_AUDIT_SEV_HIGH;
    cfg->category_mask = ELFO_AUDIT_CAT_MASK_ALL;
}

bool elfo_audit_config_disable_rule(ElfoAuditConfig *cfg, const char *rule_id) {
    if (!cfg || !rule_id || rule_id[0] == '\0') {
        return false;
    }
    for (size_t i = 0u; i < cfg->disabled_count; i++) {
        if (ascii_ieq(cfg->disabled_rules[i], rule_id)) {
            return true;
        }
    }
    if (cfg->disabled_count >= ELFO_AUDIT_MAX_DISABLED_RULES) {
        return false;
    }
    snprintf(cfg->disabled_rules[cfg->disabled_count],
             sizeof(cfg->disabled_rules[cfg->disabled_count]),
             "%s", rule_id);
    cfg->disabled_count++;
    return true;
}

bool elfo_audit_parse_severity(const char *str, ElfoAuditSeverity *out_sev) {
    if (!str || !out_sev) {
        return false;
    }
    if (ascii_ieq(str, "info")) {
        *out_sev = ELFO_AUDIT_SEV_INFO;
        return true;
    }
    if (ascii_ieq(str, "low")) {
        *out_sev = ELFO_AUDIT_SEV_LOW;
        return true;
    }
    if (ascii_ieq(str, "med") || ascii_ieq(str, "medium")) {
        *out_sev = ELFO_AUDIT_SEV_MED;
        return true;
    }
    if (ascii_ieq(str, "high")) {
        *out_sev = ELFO_AUDIT_SEV_HIGH;
        return true;
    }
    if (ascii_ieq(str, "crit") || ascii_ieq(str, "critical")) {
        *out_sev = ELFO_AUDIT_SEV_CRIT;
        return true;
    }
    return false;
}

const char *elfo_audit_severity_str(ElfoAuditSeverity sev) {
    switch (sev) {
    case ELFO_AUDIT_SEV_INFO: return "INFO";
    case ELFO_AUDIT_SEV_LOW:  return "LOW";
    case ELFO_AUDIT_SEV_MED:  return "MEDIUM";
    case ELFO_AUDIT_SEV_HIGH: return "HIGH";
    case ELFO_AUDIT_SEV_CRIT: return "CRITICAL";
    default:                  return "UNKNOWN";
    }
}

const char *elfo_audit_category_str(ElfoAuditCategory cat) {
    switch (cat) {
    case ELFO_AUDIT_CAT_SEGMENT: return "segment";
    case ELFO_AUDIT_CAT_SECTION: return "section";
    case ELFO_AUDIT_CAT_SYMBOL:  return "symbol";
    case ELFO_AUDIT_CAT_RELOC:   return "relocation";
    case ELFO_AUDIT_CAT_HEADER:  return "header";
    default:                     return "unknown";
    }
}

const char *elfo_audit_verdict_str(ElfoAuditVerdict verdict) {
    switch (verdict) {
    case ELFO_AUDIT_VERDICT_PASS: return "PASS";
    case ELFO_AUDIT_VERDICT_WARN: return "WARN";
    case ELFO_AUDIT_VERDICT_FAIL: return "FAIL";
    default:                      return "UNKNOWN";
    }
}

const char *elfo_audit_object_kind_str(ElfoAuditObjectKind kind) {
    switch (kind) {
    case ELFO_AUDIT_OBJ_NONE:    return "none";
    case ELFO_AUDIT_OBJ_HEADER:  return "header";
    case ELFO_AUDIT_OBJ_SEGMENT: return "segment";
    case ELFO_AUDIT_OBJ_SECTION: return "section";
    case ELFO_AUDIT_OBJ_SYMBOL:  return "symbol";
    case ELFO_AUDIT_OBJ_RELOC:   return "relocation";
    default:                     return "unknown";
    }
}

static bool rule_is_active(const ElfoAuditConfig *cfg,
                           ElfoAuditCategory cat,
                           ElfoAuditSeverity sev,
                           const char *rule_id) {
    uint32_t mask = (cfg->category_mask != 0u) ? cfg->category_mask : ELFO_AUDIT_CAT_MASK_ALL;
    if ((mask & (1u << (uint32_t)cat)) == 0u) {
        return false;
    }
    if ((int)sev < (int)cfg->min_severity) {
        return false;
    }
    for (size_t i = 0u; i < cfg->disabled_count; i++) {
        if (ascii_ieq(cfg->disabled_rules[i], rule_id)) {
            return false;
        }
    }
    return true;
}

static void audit_push(ElfoAuditReport *rep,
                       const ElfoAuditConfig *cfg,
                       const char *rule_id,
                       ElfoAuditCategory cat,
                       ElfoAuditSeverity sev,
                       ElfoAuditObjectKind obj_kind,
                       int32_t obj_idx,
                       int32_t rel_idx,
                       uint64_t offset,
                       const char *title,
                       const char *message,
                       const char *remediation) {
    if (!rule_is_active(cfg, cat, sev, rule_id)) {
        rep->suppressed_count++;
        return;
    }

    rep->counts[(size_t)sev]++;
    rep->cat_counts[(size_t)cat]++;

    static const uint32_t weights[5] = { 0u, 3u, 8u, 18u, 30u };
    uint32_t next_score = rep->risk_score + weights[(size_t)sev];
    rep->risk_score = (next_score > 100u) ? 100u : next_score;

    if (!rep->items || rep->count >= rep->capacity) {
        rep->dropped++;
        return;
    }

    ElfoAuditFinding *f = &rep->items[rep->count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->rule_id, sizeof(f->rule_id), "%s", rule_id ? rule_id : "AUD-UNKNOWN");
    f->category = cat;
    f->severity = sev;
    f->object_kind = obj_kind;
    f->object_index = obj_idx;
    f->related_index = rel_idx;
    f->offset = offset;
    snprintf(f->title, sizeof(f->title), "%s", title ? title : "");
    snprintf(f->message, sizeof(f->message), "%s", message ? message : "");
    snprintf(f->remediation, sizeof(f->remediation), "%s", remediation ? remediation : "");
}

static void probe_dynamic_flags(const ElfoAuditInput *in,
                                ElfoAuditReport *rep,
                                bool *out_has_df1_pie) {
    *out_has_df1_pie = false;
    if (!in->buf || !in->buf->data) {
        return;
    }

    uint64_t dyn_off = 0ULL;
    uint64_t dyn_sz = 0ULL;
    bool found_dyn = false;

    for (size_t i = 0u; i < in->phdr_count; i++) {
        if (in->phdrs[i].p_type == ELFO_PT_DYNAMIC) {
            dyn_off = in->phdrs[i].p_offset;
            dyn_sz = in->phdrs[i].p_filesz;
            found_dyn = true;
            break;
        }
    }
    if (!found_dyn) {
        for (size_t i = 0u; i < in->shdr_count; i++) {
            if (in->shdrs[i].sh_type == ELFO_SHT_DYNAMIC) {
                dyn_off = in->shdrs[i].sh_offset;
                dyn_sz = in->shdrs[i].sh_size;
                found_dyn = true;
                break;
            }
        }
    }

    if (!found_dyn || dyn_sz < 16ULL) {
        return;
    }
    uint64_t dyn_end = 0ULL;
    if (!elfo_checked_add_u64(dyn_off, dyn_sz, &dyn_end) || dyn_end > (uint64_t)in->buf->size) {
        return;
    }

    uint64_t max_entries = dyn_sz / 16ULL;
    if (max_entries > 4096ULL) {
        max_entries = 4096ULL;
    }
    for (uint64_t i = 0ULL; i < max_entries; i++) {
        uint64_t off = dyn_off + i * 16ULL;
        uint64_t tag_raw = 0ULL;
        uint64_t val = 0ULL;
        if (!elfo_read_u64_le(in->buf, off, &tag_raw) ||
            !elfo_read_u64_le(in->buf, off + 8ULL, &val)) {
            break;
        }
        int64_t d_tag = 0;
        memcpy(&d_tag, &tag_raw, sizeof(d_tag));
        if (d_tag == ELFO_DT_NULL) {
            break;
        }
        if (d_tag == ELFO_DT_TEXTREL) {
            rep->has_textrel = true;
        } else if (d_tag == ELFO_DT_BIND_NOW) {
            rep->has_bind_now = true;
        } else if (d_tag == ELFO_DT_FLAGS) {
            if ((val & ELFO_DF_TEXTREL) != 0ULL) {
                rep->has_textrel = true;
            }
            if ((val & ELFO_DF_BIND_NOW) != 0ULL) {
                rep->has_bind_now = true;
            }
        } else if (d_tag == ELFO_DT_FLAGS_1) {
            if ((val & ELFO_DF_1_NOW) != 0ULL) {
                rep->has_bind_now = true;
            }
            if ((val & ELFO_DF_1_PIE) != 0ULL) {
                *out_has_df1_pie = true;
            }
        }
    }
}

static void audit_header_consistency(const ElfoAuditInput *in,
                                     const ElfoAuditConfig *cfg,
                                     ElfoAuditReport *rep) {
    bool emitted_overflow = false;
    bool emitted_trunc = false;
    bool saw_hdr_overlap = false;

    if (in->parse_findings) {
        for (size_t i = 0u; i < in->parse_findings->count; i++) {
            const ElfoFinding *pf = &in->parse_findings->items[i];
            if (pf->status == ELFO_ERR_OVERFLOW || strstr(pf->code, "OVERFLOW") != NULL) {
                if (!emitted_overflow) {
                    emitted_overflow = true;
                    audit_push(rep, cfg, "AUD-HDR-OVERFLOW", ELFO_AUDIT_CAT_HEADER,
                               ELFO_AUDIT_SEV_CRIT, ELFO_AUDIT_OBJ_HEADER,
                               pf->segment_index, -1, pf->offset,
                               "Integer overflow in ELF layout",
                               pf->message,
                               "Reject malformed ELF; ensure all offset+size fields stay within 64-bit bounds.");
                }
            } else if (strstr(pf->code, "TRUNCATED") != NULL ||
                       strcmp(pf->code, "ELFO-PHDR-OOB") == 0 ||
                       strcmp(pf->code, "ELFO-SHDR-TABLE-OOB") == 0 ||
                       strcmp(pf->code, "ELFO-SHDR-OOB") == 0) {
                emitted_trunc = true;
                audit_push(rep, cfg, "AUD-HDR-TRUNCATED", ELFO_AUDIT_CAT_HEADER,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER,
                           pf->segment_index, -1, pf->offset,
                           "Truncated or out-of-bounds ELF table",
                           pf->message,
                           "Verify file integrity; truncated headers/tables prevent safe static analysis.");
            } else if (strcmp(pf->code, "ELFO-PHDR-OVERLAP-HDR") == 0 ||
                       strcmp(pf->code, "ELFO-SHDR-OVERLAP-HDR") == 0) {
                saw_hdr_overlap = true;
                audit_push(rep, cfg, "AUD-HDR-TABLE-OVERLAP", ELFO_AUDIT_CAT_HEADER,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER,
                           -1, -1, pf->offset,
                           "ELF header overlapped by metadata table",
                           pf->message,
                           "Ensure e_phoff and e_shoff begin at or after offset 64 (e_ehsize).");
            }
        }
    }

    if (!in->header_decoded) {
        if (!emitted_trunc && !emitted_overflow && in->parse_status != ELFO_OK) {
            audit_push(rep, cfg, "AUD-HDR-TRUNCATED", ELFO_AUDIT_CAT_HEADER,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "Invalid or undecodable ELF64 header",
                       elfo_status_str(in->parse_status),
                       "Provide a valid little-endian x86-64 ELF64 binary.");
        }
        return;
    }

    const ElfoHeader *hdr = in->hdr;
    if (!emitted_overflow && in->parse_status == ELFO_ERR_OVERFLOW) {
        audit_push(rep, cfg, "AUD-HDR-OVERFLOW", ELFO_AUDIT_CAT_HEADER,
                   ELFO_AUDIT_SEV_CRIT, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                   "Integer overflow in ELF metadata",
                   "64-bit arithmetic overflow encountered during table parsing.",
                   "Reject binary; inspect e_phoff/e_shoff and section sizes.");
    }

    /* Check Phdr table vs Shdr table file range overlap */
    if (!saw_hdr_overlap && hdr->e_phnum > 0u && in->shdr_count > 0u &&
        hdr->e_phoff != 0ULL && hdr->e_shoff != 0ULL &&
        hdr->e_phentsize >= ELFO_PHDR64_SIZE && hdr->e_shentsize >= ELFO_SHDR64_SIZE) {
        uint64_t ph_bytes = 0ULL, ph_end = 0ULL;
        uint64_t sh_bytes = 0ULL, sh_end = 0ULL;
        if (elfo_checked_mul_u64((uint64_t)hdr->e_phnum, (uint64_t)hdr->e_phentsize, &ph_bytes) &&
            elfo_checked_add_u64(hdr->e_phoff, ph_bytes, &ph_end) &&
            elfo_checked_mul_u64((uint64_t)in->shdr_count, (uint64_t)hdr->e_shentsize, &sh_bytes) &&
            elfo_checked_add_u64(hdr->e_shoff, sh_bytes, &sh_end) &&
            aud_ranges_overlap_u64(hdr->e_phoff, ph_end, hdr->e_shoff, sh_end)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Phdr table [0x%llx..0x%llx) overlaps Shdr table [0x%llx..0x%llx)",
                     (unsigned long long)hdr->e_phoff, (unsigned long long)ph_end,
                     (unsigned long long)hdr->e_shoff, (unsigned long long)sh_end);
            audit_push(rep, cfg, "AUD-HDR-TABLE-OVERLAP", ELFO_AUDIT_CAT_HEADER,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, hdr->e_phoff,
                       "Phdr and Shdr tables overlap",
                       msg,
                       "Separate program header and section header table file ranges.");
        }
    }

    /* Entry point cross-consistency for executables and shared objects */
    if (hdr->e_type == ELFO_ET_EXEC || hdr->e_type == ELFO_ET_DYN) {
        if (in->prog_summary && in->prog_summary->load_count == 0u) {
            audit_push(rep, cfg, "AUD-HDR-ENTRY-INVALID", ELFO_AUDIT_CAT_HEADER,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "Executable/DYN has zero PT_LOAD segments",
                       "ELF executable or shared object defines no PT_LOAD segments.",
                       "Rebuild binary with standard linker script producing loadable segments.");
        } else if (hdr->e_type == ELFO_ET_EXEC && hdr->e_entry == 0ULL) {
            audit_push(rep, cfg, "AUD-HDR-ENTRY-INVALID", ELFO_AUDIT_CAT_HEADER,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "ET_EXEC has null e_entry",
                       "Executable (ET_EXEC) specifies e_entry = 0x0.",
                       "Set a valid entry point inside an executable PT_LOAD segment.");
        } else if (hdr->e_entry != 0ULL && in->prog_summary && !in->prog_summary->entry_in_exec_load) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "e_entry (0x%llx) is outside any executable PT_LOAD segment",
                     (unsigned long long)hdr->e_entry);
            audit_push(rep, cfg, "AUD-HDR-ENTRY-INVALID", ELFO_AUDIT_CAT_HEADER,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, hdr->e_entry,
                       "Entry point outside executable PT_LOAD",
                       msg,
                       "Point e_entry at valid executable code within a PF_X PT_LOAD segment.");
        }
    }
}

static void audit_segments(const ElfoAuditInput *in,
                           const ElfoAuditConfig *cfg,
                           ElfoAuditReport *rep) {
    if (!in->header_decoded) {
        return;
    }
    const ElfoHeader *hdr = in->hdr;
    bool is_exec_or_dyn = (hdr->e_type == ELFO_ET_EXEC || hdr->e_type == ELFO_ET_DYN);

    for (size_t i = 0u; i < in->phdr_count; i++) {
        const ElfoPhdr *p = &in->phdrs[i];

        if (p->p_type == ELFO_PT_GNU_STACK) {
            if ((p->p_flags & ELFO_PF_X) != 0u) {
                audit_push(rep, cfg, "AUD-SEG-EXEC-STACK", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_CRIT, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, -1, p->p_offset,
                           "Executable stack (PT_GNU_STACK PF_X)",
                           "PT_GNU_STACK has PF_X set, enabling stack code execution.",
                           "Relink with -Wl,-z,noexecstack and remove executable stack annotations.");
            }
        } else if (p->p_type == ELFO_PT_LOAD) {
            if ((p->p_flags & (ELFO_PF_W | ELFO_PF_X)) == (ELFO_PF_W | ELFO_PF_X)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u at vaddr 0x%llx maps writable + executable (RWE) memory",
                         p->index, (unsigned long long)p->p_vaddr);
                audit_push(rep, cfg, "AUD-SEG-WX", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_CRIT, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, -1, p->p_offset,
                           "W^X violation in PT_LOAD segment",
                           msg,
                           "Split writable data and executable code into separate non-W+X PT_LOAD segments.");
            }

            if (p->p_align == 0ULL || (p->p_align > 1ULL && !aud_is_pow2_u64(p->p_align))) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u has invalid p_align=0x%llx (must be power of two)",
                         p->index, (unsigned long long)p->p_align);
                audit_push(rep, cfg, "AUD-SEG-ALIGN", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, -1, p->p_offset,
                           "Invalid PT_LOAD alignment",
                           msg,
                           "Set p_align to page alignment (e.g. 0x1000) matching vaddr % align == offset % align.");
            } else if (p->p_align > 1ULL && (p->p_vaddr % p->p_align) != (p->p_offset % p->p_align)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u violates congruence: vaddr 0x%llx != offset 0x%llx (mod 0x%llx)",
                         p->index, (unsigned long long)p->p_vaddr,
                         (unsigned long long)p->p_offset, (unsigned long long)p->p_align);
                audit_push(rep, cfg, "AUD-SEG-ALIGN", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, -1, p->p_offset,
                           "PT_LOAD page congruence mismatch",
                           msg,
                           "Ensure p_vaddr % p_align equals p_offset % p_align for safe mmap loading.");
            }
        }
    }

    if (is_exec_or_dyn && in->prog_summary) {
        if (!in->prog_summary->has_gnu_stack) {
            audit_push(rep, cfg, "AUD-SEG-NO-STACK", ELFO_AUDIT_CAT_SEGMENT,
                       ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "Missing PT_GNU_STACK segment",
                       "Binary omits PT_GNU_STACK; legacy loaders may default to executable stack.",
                       "Link with -Wl,-z,noexecstack so PT_GNU_STACK (RW) is emitted.");
        }
        if (rep->has_dynamic && !rep->has_gnu_relro) {
            audit_push(rep, cfg, "AUD-SEG-NO-RELRO", ELFO_AUDIT_CAT_SEGMENT,
                       ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "Missing PT_GNU_RELRO on dynamic binary",
                       "Dynamic binary lacks PT_GNU_RELRO; GOT and init/fini arrays stay writable.",
                       "Relink with -Wl,-z,relro,-z,now for Full RELRO protection.");
        }
    }

    /* Pairwise PT_LOAD VA overlap */
    for (size_t i = 0u; i < in->phdr_count; i++) {
        if (in->phdrs[i].p_type != ELFO_PT_LOAD || in->phdrs[i].p_memsz == 0ULL) {
            continue;
        }
        uint64_t a_end = 0ULL;
        if (!elfo_checked_add_u64(in->phdrs[i].p_vaddr, in->phdrs[i].p_memsz, &a_end)) {
            continue;
        }
        for (size_t j = i + 1u; j < in->phdr_count; j++) {
            if (in->phdrs[j].p_type != ELFO_PT_LOAD || in->phdrs[j].p_memsz == 0ULL) {
                continue;
            }
            uint64_t b_end = 0ULL;
            if (!elfo_checked_add_u64(in->phdrs[j].p_vaddr, in->phdrs[j].p_memsz, &b_end)) {
                continue;
            }
            if (aud_ranges_overlap_u64(in->phdrs[i].p_vaddr, a_end,
                                       in->phdrs[j].p_vaddr, b_end)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u [0x%llx..0x%llx) overlaps PT_LOAD #%u [0x%llx..0x%llx)",
                         in->phdrs[i].index, (unsigned long long)in->phdrs[i].p_vaddr,
                         (unsigned long long)a_end,
                         in->phdrs[j].index, (unsigned long long)in->phdrs[j].p_vaddr,
                         (unsigned long long)b_end);
                audit_push(rep, cfg, "AUD-SEG-VA-OVERLAP", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)in->phdrs[j].index, (int32_t)in->phdrs[i].index,
                           in->phdrs[j].p_vaddr,
                           "Overlapping PT_LOAD virtual address ranges",
                           msg,
                           "Assign disjoint virtual address ranges to every PT_LOAD segment.");
            }
        }
    }

    /* Cross-check ALLOC sections vs containing PT_LOAD segments */
    for (size_t si = 0u; si < in->shdr_count; si++) {
        const ElfoShdr *s = &in->shdrs[si];
        if ((s->sh_flags & ELFO_SHF_ALLOC) == 0ULL ||
            (s->sh_flags & ELFO_SHF_TLS) != 0ULL ||
            s->sh_size == 0ULL) {
            continue;
        }
        uint64_t s_end = 0ULL;
        if (!elfo_checked_add_u64(s->sh_addr, s->sh_size, &s_end)) {
            continue;
        }

        bool is_text = (strcmp(s->name, ".text") == 0);
        bool is_ctl_sensitive = (s->sh_type == ELFO_SHT_INIT_ARRAY ||
                                 s->sh_type == ELFO_SHT_FINI_ARRAY ||
                                 s->sh_type == ELFO_SHT_PREINIT_ARRAY ||
                                 strcmp(s->name, ".got") == 0);
        bool covered_relro = aud_range_covered_by_relro(in->phdrs, in->phdr_count,
                                                        s->sh_addr, s->sh_size);

        for (size_t pi = 0u; pi < in->phdr_count; pi++) {
            const ElfoPhdr *p = &in->phdrs[pi];
            if (p->p_type != ELFO_PT_LOAD || p->p_memsz == 0ULL) {
                continue;
            }
            uint64_t p_end = 0ULL;
            if (!elfo_checked_add_u64(p->p_vaddr, p->p_memsz, &p_end)) {
                continue;
            }
            if (!aud_ranges_overlap_u64(s->sh_addr, s_end, p->p_vaddr, p_end)) {
                continue;
            }

            if ((p->p_flags & ELFO_PF_W) != 0u) {
                if (is_text) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Writable PT_LOAD #%u covers .text section #%u (0x%llx)",
                             p->index, s->index, (unsigned long long)s->sh_addr);
                    audit_push(rep, cfg, "AUD-SEG-RW-SENSITIVE", ELFO_AUDIT_CAT_SEGMENT,
                               ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SEGMENT,
                               (int32_t)p->index, (int32_t)s->index, s->sh_addr,
                               "Writable PT_LOAD covers .text code",
                               msg,
                               "Map .text exclusively inside a read-execute (R-E) PT_LOAD segment.");
                } else if (is_ctl_sensitive && !covered_relro) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Writable PT_LOAD #%u covers %.24s (#%u) without PT_GNU_RELRO",
                             p->index, s->name[0] ? s->name : elfo_shtype_str(s->sh_type),
                             s->index);
                    audit_push(rep, cfg, "AUD-SEG-RW-SENSITIVE", ELFO_AUDIT_CAT_SEGMENT,
                               ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SEGMENT,
                               (int32_t)p->index, (int32_t)s->index, s->sh_addr,
                               "Sensitive control section writable at runtime",
                               msg,
                               "Cover init/fini arrays and .got with PT_GNU_RELRO (-Wl,-z,relro).");
                }
            }

            if ((s->sh_flags & ELFO_SHF_EXECINSTR) != 0ULL && (p->p_flags & ELFO_PF_X) == 0u) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Executable section #%u (%.24s) mapped in non-exec PT_LOAD #%u",
                         s->index, s->name[0] ? s->name : "<sec>", p->index);
                audit_push(rep, cfg, "AUD-SEG-FLAG-MISMATCH", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, (int32_t)s->index, s->sh_addr,
                           "Section SHF_EXECINSTR inside non-exec segment",
                           msg,
                           "Align segment PF_X permission with mapped SHF_EXECINSTR sections.");
            }
            if ((s->sh_flags & ELFO_SHF_WRITE) != 0ULL && (p->p_flags & ELFO_PF_W) == 0u) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Writable section #%u (%.24s) mapped in read-only PT_LOAD #%u",
                         s->index, s->name[0] ? s->name : "<sec>", p->index);
                audit_push(rep, cfg, "AUD-SEG-FLAG-MISMATCH", ELFO_AUDIT_CAT_SEGMENT,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SEGMENT,
                           (int32_t)p->index, (int32_t)s->index, s->sh_addr,
                           "Section SHF_WRITE inside non-writable segment",
                           msg,
                           "Ensure SHF_WRITE sections reside in a PF_W PT_LOAD segment.");
            }
        }
    }
}

static void audit_sections(const ElfoAuditInput *in,
                           const ElfoAuditConfig *cfg,
                           ElfoAuditReport *rep) {
    if (!in->header_decoded) {
        return;
    }
    bool is_rel = (in->hdr->e_type == ELFO_ET_REL);
    bool is_exec_or_dyn = (in->hdr->e_type == ELFO_ET_EXEC || in->hdr->e_type == ELFO_ET_DYN);
    bool saw_note_gnu_stack = false;

    for (size_t i = 0u; i < in->shdr_count; i++) {
        const ElfoShdr *s = &in->shdrs[i];
        const char *sname = s->name[0] ? s->name : "<unnamed>";

        if (strcmp(s->name, ".note.GNU-stack") == 0) {
            saw_note_gnu_stack = true;
            if ((s->sh_flags & ELFO_SHF_EXECINSTR) != 0ULL) {
                audit_push(rep, cfg, "AUD-SEC-EXEC-NOTE-STACK", ELFO_AUDIT_CAT_SECTION,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                           (int32_t)s->index, -1, s->sh_offset,
                           "Executable .note.GNU-stack section",
                           ".note.GNU-stack carries SHF_EXECINSTR, requesting an executable stack.",
                           "Assemble/compile with -Wa,--noexecstack or add .section .note.GNU-stack,\"\",@progbits.");
            } else {
                rep->has_nx_note_stack = true;
            }
        }

        if ((s->sh_flags & (ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR)) ==
            (ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Section #%u (%.32s) has both SHF_WRITE and SHF_EXECINSTR",
                     s->index, sname);
            audit_push(rep, cfg, "AUD-SEC-WX", ELFO_AUDIT_CAT_SECTION,
                       ELFO_AUDIT_SEV_CRIT, ELFO_AUDIT_OBJ_SECTION,
                       (int32_t)s->index, -1, s->sh_offset,
                       "W+X section permissions",
                       msg,
                       "Remove SHF_WRITE or SHF_EXECINSTR so no section is both writable and executable.");
        }

        if (s->sh_type != ELFO_SHT_NULL && s->sh_type != ELFO_SHT_NOBITS && s->sh_size > 0ULL) {
            uint64_t fend = 0ULL;
            if (!elfo_checked_add_u64(s->sh_offset, s->sh_size, &fend) ||
                (in->buf && fend > (uint64_t)in->buf->size)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s) file range exceeds binary bounds",
                         s->index, sname);
                audit_push(rep, cfg, "AUD-SEC-OOB", ELFO_AUDIT_CAT_SECTION,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           (int32_t)s->index, -1, s->sh_offset,
                           "Out-of-bounds section file range",
                           msg,
                           "Verify binary truncation or corrupted section header sh_offset/sh_size.");
            }
        }

        if (s->sh_type == ELFO_SHT_NOBITS) {
            bool bad_name = (strcmp(s->name, ".text") == 0 ||
                             strcmp(s->name, ".init_array") == 0 ||
                             strcmp(s->name, ".fini_array") == 0 ||
                             strcmp(s->name, ".got") == 0);
            if ((s->sh_flags & ELFO_SHF_EXECINSTR) != 0ULL || bad_name ||
                (in->buf && s->sh_offset > (uint64_t)in->buf->size)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "SHT_NOBITS section #%u (%.32s) has anomalous flags/name/offset",
                         s->index, sname);
                audit_push(rep, cfg, "AUD-SEC-NOBITS-ANOMALY", ELFO_AUDIT_CAT_SECTION,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                           (int32_t)s->index, -1, s->sh_offset,
                           "Anomalous SHT_NOBITS section",
                           msg,
                           "Ensure SHT_NOBITS is reserved for non-executable zero-init sections like .bss.");
            }
        }

        if (s->sh_type == ELFO_SHT_SHLIB) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Section #%u (%.32s) uses reserved/unspecified SHT_SHLIB type",
                     s->index, sname);
            audit_push(rep, cfg, "AUD-SEC-SHLIB-ENTSIZE", ELFO_AUDIT_CAT_SECTION,
                       ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                       (int32_t)s->index, -1, s->sh_offset,
                       "Reserved SHT_SHLIB section",
                       msg,
                       "Remove non-standard SHT_SHLIB section from ELF.");
        } else if (s->sh_type == ELFO_SHT_SYMTAB || s->sh_type == ELFO_SHT_DYNSYM ||
                   s->sh_type == ELFO_SHT_RELA || s->sh_type == ELFO_SHT_REL ||
                   s->sh_type == ELFO_SHT_SYMTAB_SHNDX) {
            uint64_t min_es = (s->sh_type == ELFO_SHT_SYMTAB_SHNDX) ? 4ULL :
                              (s->sh_type == ELFO_SHT_REL) ? 16ULL : 24ULL;
            if (s->sh_entsize < min_es || (s->sh_size > 0ULL && (s->sh_size % s->sh_entsize) != 0ULL)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Table section #%u (%.28s) invalid sh_entsize=%llu for sh_size=%llu",
                         s->index, sname, (unsigned long long)s->sh_entsize,
                         (unsigned long long)s->sh_size);
                audit_push(rep, cfg, "AUD-SEC-SHLIB-ENTSIZE", ELFO_AUDIT_CAT_SECTION,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                           (int32_t)s->index, -1, s->sh_offset,
                           "Invalid table sh_entsize",
                           msg,
                           "Repair sh_entsize and sh_size to match System V ELF64 entry sizes.");
            }
        }

        if ((strcmp(s->name, ".eh_frame") == 0 || s->sh_type == ELFO_SHT_X86_64_UNWIND) &&
            (s->sh_flags & ELFO_SHF_WRITE) != 0ULL) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Unwind section #%u (%.32s) is marked writable (SHF_WRITE)",
                     s->index, sname);
            audit_push(rep, cfg, "AUD-SEC-WRITABLE-EH-FINI", ELFO_AUDIT_CAT_SECTION,
                       ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                       (int32_t)s->index, -1, s->sh_offset,
                       "Writable .eh_frame unwind metadata",
                       msg,
                       "Mark .eh_frame read-only (remove SHF_WRITE) to prevent unwind table tampering.");
        }

        if (is_exec_or_dyn &&
            (s->sh_type == ELFO_SHT_INIT_ARRAY || s->sh_type == ELFO_SHT_FINI_ARRAY ||
             s->sh_type == ELFO_SHT_PREINIT_ARRAY) &&
            (s->sh_flags & ELFO_SHF_WRITE) != 0ULL &&
            !aud_range_covered_by_relro(in->phdrs, in->phdr_count, s->sh_addr, s->sh_size)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Constructor/destructor section #%u (%.24s) is writable without RELRO",
                     s->index, sname);
            audit_push(rep, cfg, "AUD-SEC-WRITABLE-EH-FINI", ELFO_AUDIT_CAT_SECTION,
                       ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SECTION,
                       (int32_t)s->index, -1, s->sh_offset,
                       "Writable init/fini array outside RELRO",
                       msg,
                       "Protect .init_array/.fini_array with PT_GNU_RELRO (-Wl,-z,relro).");
        }
    }

    if (is_rel && in->shdr_count > 0u && !saw_note_gnu_stack) {
        audit_push(rep, cfg, "AUD-SEC-EXEC-NOTE-STACK", ELFO_AUDIT_CAT_SECTION,
                   ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                   "Missing .note.GNU-stack in ET_REL object",
                   "Relocatable object omits .note.GNU-stack; linker may treat stack as executable.",
                   "Compile/assemble with -Wa,--noexecstack so non-exec .note.GNU-stack is emitted.");
    }

    /* Pairwise section file range overlaps */
    for (size_t i = 0u; i < in->shdr_count; i++) {
        const ElfoShdr *a = &in->shdrs[i];
        uint64_t a_end = 0ULL;
        if (a->sh_type == ELFO_SHT_NULL || a->sh_type == ELFO_SHT_NOBITS || a->sh_size == 0ULL ||
            !elfo_checked_add_u64(a->sh_offset, a->sh_size, &a_end)) {
            continue;
        }
        for (size_t j = i + 1u; j < in->shdr_count; j++) {
            const ElfoShdr *b = &in->shdrs[j];
            uint64_t b_end = 0ULL;
            if (b->sh_type == ELFO_SHT_NULL || b->sh_type == ELFO_SHT_NOBITS || b->sh_size == 0ULL ||
                !elfo_checked_add_u64(b->sh_offset, b->sh_size, &b_end)) {
                continue;
            }
            if (aud_ranges_overlap_u64(a->sh_offset, a_end, b->sh_offset, b_end)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Sections #%u (%.20s) and #%u (%.20s) overlap in file bytes",
                         a->index, a->name[0] ? a->name : "-",
                         b->index, b->name[0] ? b->name : "-");
                audit_push(rep, cfg, "AUD-SEC-FILE-OVERLAP", ELFO_AUDIT_CAT_SECTION,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           (int32_t)a->index, (int32_t)b->index, a->sh_offset,
                           "Overlapping section file ranges",
                           msg,
                           "Ensure every non-NOBITS section owns a disjoint file byte span.");
            }
        }
    }
}

static void audit_symbols(const ElfoAuditInput *in,
                          const ElfoAuditConfig *cfg,
                          ElfoAuditReport *rep) {
    if (!in->header_decoded) {
        return;
    }

    if (in->parse_findings) {
        for (size_t i = 0u; i < in->parse_findings->count; i++) {
            const ElfoFinding *pf = &in->parse_findings->items[i];
            if (strcmp(pf->code, "ELFO-SYM-XINDEX-MISSING") == 0) {
                audit_push(rep, cfg, "AUD-SYM-XINDEX-MISSING", ELFO_AUDIT_CAT_SYMBOL,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           pf->segment_index, -1, pf->offset,
                           "SHN_XINDEX without SHT_SYMTAB_SHNDX",
                           pf->message,
                           "Provide a matching SHT_SYMTAB_SHNDX table linked to the symbol table.");
            } else if (strcmp(pf->code, "ELFO-SYM-SHNDX-OOB") == 0) {
                audit_push(rep, cfg, "AUD-SYM-SHNDX-OOB", ELFO_AUDIT_CAT_SYMBOL,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           pf->segment_index, -1, pf->offset,
                           "Symbol st_shndx out of range",
                           pf->message,
                           "Ensure symbol section indices reference valid entries below e_shnum.");
            } else if (strcmp(pf->code, "ELFO-SYM-UNDEF-NONZERO") == 0 ||
                       strcmp(pf->code, "ELFO-SYM-ORDER-LOCAL") == 0 ||
                       strcmp(pf->code, "ELFO-SYM-ORDER-GLOBAL") == 0) {
                audit_push(rep, cfg, "AUD-SYM-TYPE-MISMATCH", ELFO_AUDIT_CAT_SYMBOL,
                           ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_SECTION,
                           pf->segment_index, -1, pf->offset,
                           "Symbol table structural invariant violation",
                           pf->message,
                           "Ensure STN_UNDEF is zeroed and local symbols precede sh_info.");
            }
        }
    }

    if (in->sec_summary && in->shdr_count > 0u) {
        if (!in->sec_summary->has_symtab && in->sec_summary->has_dynsym) {
            audit_push(rep, cfg, "AUD-SYM-STRIPPED", ELFO_AUDIT_CAT_SYMBOL,
                       ELFO_AUDIT_SEV_INFO, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "Static .symtab stripped (.dynsym retained)",
                       "Binary has no SHT_SYMTAB section; only dynamic symbols (.dynsym) remain.",
                       "Use unstripped debug artifacts when full internal symbol audit is required.");
        } else if (!in->sec_summary->has_symtab && !in->sec_summary->has_dynsym &&
                   in->hdr->e_type != ELFO_ET_CORE) {
            audit_push(rep, cfg, "AUD-SYM-STRIPPED", ELFO_AUDIT_CAT_SYMBOL,
                       ELFO_AUDIT_SEV_INFO, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                       "All symbol tables stripped",
                       "Binary contains neither .symtab nor .dynsym.",
                       "Retain symbol metadata in build artifacts for provenance verification.");
        }
    }

    bool is_rel = (in->hdr->e_type == ELFO_ET_REL);
    for (size_t i = 0u; i < in->sym_count; i++) {
        const ElfoSym *sym = &in->syms[i];
        const char *sname = sym->name[0] ? sym->name : "<unnamed>";

        if (sym->index == 0u) {
            continue;
        }

        if (sym->type == ELFO_STT_GNU_IFUNC || sym->bind == ELFO_STB_GNU_UNIQUE) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol #%u (%.36s) uses %s",
                     sym->index, sname,
                     (sym->type == ELFO_STT_GNU_IFUNC) ? "STT_GNU_IFUNC resolver" : "STB_GNU_UNIQUE binding");
            audit_push(rep, cfg, "AUD-SYM-IFUNC-UNIQUE", ELFO_AUDIT_CAT_SYMBOL,
                       ELFO_AUDIT_SEV_INFO, ELFO_AUDIT_OBJ_SYMBOL,
                       (int32_t)sym->index, (int32_t)sym->section_index, sym->st_value,
                       "GNU IFUNC / UNIQUE symbol extension",
                       msg,
                       "Review IFUNC resolvers carefully; they execute during dynamic symbol resolution.");
        }

        if (sym->is_undef) {
            if (sym->is_local ||
                sym->visibility == ELFO_STV_HIDDEN ||
                sym->visibility == ELFO_STV_INTERNAL) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Undefined symbol #%u (%.32s) has %s/%s attributes",
                         sym->index, sname,
                         elfo_sym_bind_str(sym->bind),
                         elfo_sym_vis_str(sym->visibility));
                audit_push(rep, cfg, "AUD-SYM-TYPE-MISMATCH", ELFO_AUDIT_CAT_SYMBOL,
                           ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_SYMBOL,
                           (int32_t)sym->index, (int32_t)sym->section_index, 0ULL,
                           "Undefined symbol binding/visibility mismatch",
                           msg,
                           "Undefined external imports should use GLOBAL/WEAK binding and DEFAULT visibility.");
            }
            continue;
        }

        if (sym->type == ELFO_STT_FILE && (!sym->is_local || !sym->is_abs)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "STT_FILE symbol #%u (%.32s) expected LOCAL + ABS",
                     sym->index, sname);
            audit_push(rep, cfg, "AUD-SYM-TYPE-MISMATCH", ELFO_AUDIT_CAT_SYMBOL,
                       ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_SYMBOL,
                       (int32_t)sym->index, (int32_t)sym->section_index, 0ULL,
                       "STT_FILE symbol attribute mismatch",
                       msg,
                       "Ensure STT_FILE symbols carry STB_LOCAL binding and SHN_ABS.");
        }

        if (!sym->is_abs && !sym->is_common &&
            (size_t)sym->resolved_shndx < in->shdr_count && sym->resolved_shndx > 0u) {
            const ElfoShdr *tsec = &in->shdrs[sym->resolved_shndx];

            if (sym->type == ELFO_STT_FUNC &&
                (tsec->sh_flags & ELFO_SHF_ALLOC) != 0ULL &&
                (tsec->sh_flags & ELFO_SHF_EXECINSTR) == 0ULL) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "STT_FUNC symbol #%u (%.28s) defined in non-executable section %.24s",
                         sym->index, sname, tsec->name[0] ? tsec->name : "<sec>");
                audit_push(rep, cfg, "AUD-SYM-TYPE-MISMATCH", ELFO_AUDIT_CAT_SYMBOL,
                           ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_SYMBOL,
                           (int32_t)sym->index, (int32_t)sym->resolved_shndx, sym->st_value,
                           "Function symbol in non-executable section",
                           msg,
                           "Verify symbol type/section placement; functions belong in SHF_EXECINSTR sections.");
            }

            if (sym->type != ELFO_STT_TLS && (tsec->sh_flags & ELFO_SHF_TLS) == 0ULL) {
                if (is_rel) {
                    uint64_t sym_end = 0ULL;
                    if (!elfo_checked_add_u64(sym->st_value, sym->st_size, &sym_end) ||
                        sym_end > tsec->sh_size) {
                        char msg[160];
                        snprintf(msg, sizeof(msg),
                                 "ET_REL symbol #%u (%.28s) [0x%llx+0x%llx) exceeds %.20s size 0x%llx",
                                 sym->index, sname,
                                 (unsigned long long)sym->st_value,
                                 (unsigned long long)sym->st_size,
                                 tsec->name[0] ? tsec->name : "<sec>",
                                 (unsigned long long)tsec->sh_size);
                        audit_push(rep, cfg, "AUD-SYM-VAL-OOB", ELFO_AUDIT_CAT_SYMBOL,
                                   ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SYMBOL,
                                   (int32_t)sym->index, (int32_t)sym->resolved_shndx, sym->st_value,
                                   "Symbol exceeds section bounds (ET_REL)",
                                   msg,
                                   "Ensure st_value + st_size stays within the target section's sh_size.");
                    }
                } else if ((tsec->sh_flags & ELFO_SHF_ALLOC) != 0ULL && tsec->sh_size > 0ULL) {
                    uint64_t sec_end = 0ULL;
                    uint64_t sym_end = 0ULL;
                    bool sec_ok = elfo_checked_add_u64(tsec->sh_addr, tsec->sh_size, &sec_end);
                    bool sym_ok = elfo_checked_add_u64(sym->st_value, sym->st_size, &sym_end);
                    bool oob = !sec_ok || !sym_ok ||
                               sym->st_value < tsec->sh_addr ||
                               (sym->st_size > 0ULL ? (sym_end > sec_end) : (sym->st_value > sec_end));
                    if (oob) {
                        char msg[160];
                        snprintf(msg, sizeof(msg),
                                 "Symbol #%u (%.28s) VA 0x%llx (sz=%llu) outside %.20s [0x%llx..0x%llx]",
                                 sym->index, sname,
                                 (unsigned long long)sym->st_value,
                                 (unsigned long long)sym->st_size,
                                 tsec->name[0] ? tsec->name : "<sec>",
                                 (unsigned long long)tsec->sh_addr,
                                 (unsigned long long)sec_end);
                        audit_push(rep, cfg, "AUD-SYM-VAL-OOB", ELFO_AUDIT_CAT_SYMBOL,
                                   ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_SYMBOL,
                                   (int32_t)sym->index, (int32_t)sym->resolved_shndx, sym->st_value,
                                   "Symbol address outside target section",
                                   msg,
                                   "Verify symbol st_value/st_size against containing ALLOC section bounds.");
                    }
                }
            }
        }
    }
}

static bool va_in_any_load(const ElfoPhdr *phdrs,
                           size_t phdr_count,
                           uint64_t va,
                           bool *out_writable) {
    if (out_writable) {
        *out_writable = false;
    }
    for (size_t i = 0u; i < phdr_count; i++) {
        if (phdrs[i].p_type != ELFO_PT_LOAD || phdrs[i].p_memsz == 0ULL) {
            continue;
        }
        uint64_t end = 0ULL;
        if (!elfo_checked_add_u64(phdrs[i].p_vaddr, phdrs[i].p_memsz, &end)) {
            continue;
        }
        if (va >= phdrs[i].p_vaddr && va < end) {
            if (out_writable) {
                *out_writable = (phdrs[i].p_flags & ELFO_PF_W) != 0u;
            }
            return true;
        }
    }
    return false;
}

static void audit_relocations(const ElfoAuditInput *in,
                              const ElfoAuditConfig *cfg,
                              ElfoAuditReport *rep) {
    if (!in->header_decoded) {
        return;
    }
    const ElfoHeader *hdr = in->hdr;
    bool is_rel = (hdr->e_type == ELFO_ET_REL);
    bool is_exec_or_dyn = (hdr->e_type == ELFO_ET_EXEC || hdr->e_type == ELFO_ET_DYN);

    if (hdr->e_type == ELFO_ET_EXEC) {
        audit_push(rep, cfg, "AUD-REL-NO-PIE", ELFO_AUDIT_CAT_RELOC,
                   ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                   "Non-PIE executable (ET_EXEC, no ASLR)",
                   "Binary is ET_EXEC with fixed virtual addresses; code/data base cannot be randomized by ASLR.",
                   "Compile and link with -fPIE -pie to produce an ASLR-compatible PIE binary.");
    }

    if (rep->has_textrel) {
        audit_push(rep, cfg, "AUD-REL-TEXTREL", ELFO_AUDIT_CAT_RELOC,
                   ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                   "DT_TEXTREL / DF_TEXTREL enabled",
                   "Dynamic section requests text relocations, forcing writable code pages at runtime.",
                   "Compile all objects with -fPIC / -fPIE and eliminate non-PIC absolute relocations.");
    }

    if (in->parse_findings) {
        for (size_t i = 0u; i < in->parse_findings->count; i++) {
            const ElfoFinding *pf = &in->parse_findings->items[i];
            if (strcmp(pf->code, "ELFO-RELA-SYM-OOB") == 0 ||
                strcmp(pf->code, "ELFO-RELA-BAD-LINK") == 0 ||
                strcmp(pf->code, "ELFO-RELA-BAD-INFO") == 0) {
                audit_push(rep, cfg, "AUD-REL-BAD-SYM", ELFO_AUDIT_CAT_RELOC,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           pf->segment_index, -1, pf->offset,
                           "Invalid relocation symbol or section link",
                           pf->message,
                           "Ensure relocation r_sym, sh_link, and sh_info point within valid table bounds.");
            } else if (strcmp(pf->code, "ELFO-RELA-OFFSET-OOB") == 0) {
                audit_push(rep, cfg, "AUD-REL-OFFSET-OOB", ELFO_AUDIT_CAT_RELOC,
                           ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_SECTION,
                           pf->segment_index, -1, pf->offset,
                           "Relocation offset outside target section",
                           pf->message,
                           "Verify relocation r_offset lies within target sh_info section bounds.");
            }
        }
    }

    bool saw_got_or_plt_reloc = false;
    for (size_t i = 0u; i < in->reloc_count; i++) {
        const ElfoReloc *r = &in->relocs[i];

        if (r->r_type == ELFO_R_X86_64_JUMP_SLOT || r->r_type == ELFO_R_X86_64_GLOB_DAT) {
            saw_got_or_plt_reloc = true;
        }

        if (r->r_type == ELFO_R_X86_64_COPY) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc #%u in %.24s uses R_X86_64_COPY for %.48s",
                     r->index, r->section_name[0] ? r->section_name : "<reloc>",
                     r->sym_name[0] ? r->sym_name : "<sym>");
            audit_push(rep, cfg, "AUD-REL-SUSPICIOUS", ELFO_AUDIT_CAT_RELOC,
                       ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_RELOC,
                       (int32_t)r->index, (int32_t)r->section_index, r->r_offset,
                       "R_X86_64_COPY relocation present",
                       msg,
                       "Build as PIE (-fPIE -pie) to avoid brittle COPY relocations into BSS.");
        } else if (r->r_type == ELFO_R_X86_64_IRELATIVE) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc #%u in %.24s uses R_X86_64_IRELATIVE (resolver at addend 0x%llx)",
                     r->index, r->section_name[0] ? r->section_name : "<reloc>",
                     (unsigned long long)r->r_addend);
            audit_push(rep, cfg, "AUD-REL-SUSPICIOUS", ELFO_AUDIT_CAT_RELOC,
                       ELFO_AUDIT_SEV_LOW, ELFO_AUDIT_OBJ_RELOC,
                       (int32_t)r->index, (int32_t)r->section_index, r->r_offset,
                       "R_X86_64_IRELATIVE indirect resolver",
                       msg,
                       "Verify IRELATIVE resolver function target integrity.");
        } else if (is_exec_or_dyn && r->r_type == ELFO_R_X86_64_RELATIVE &&
                   in->prog_summary && in->prog_summary->has_load_bounds) {
            uint64_t add_u = 0ULL;
            memcpy(&add_u, &r->r_addend, sizeof(add_u));
            if (r->r_addend < 0 ||
                add_u < in->prog_summary->min_vaddr ||
                add_u > in->prog_summary->max_vaddr) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "R_X86_64_RELATIVE #%u has suspicious addend %lld outside PT_LOAD span",
                         r->index, (long long)r->r_addend);
                audit_push(rep, cfg, "AUD-REL-SUSPICIOUS", ELFO_AUDIT_CAT_RELOC,
                           ELFO_AUDIT_SEV_MED, ELFO_AUDIT_OBJ_RELOC,
                           (int32_t)r->index, (int32_t)r->section_index, r->r_offset,
                           "Suspicious R_X86_64_RELATIVE addend",
                           msg,
                           "Verify dynamic relocation addend points within loaded image virtual bounds.");
            }
        }

        if (is_exec_or_dyn) {
            if (r->target_shndx != 0u && (size_t)r->target_shndx < in->shdr_count) {
                const ElfoShdr *tsec = &in->shdrs[r->target_shndx];
                if ((tsec->sh_flags & ELFO_SHF_EXECINSTR) != 0ULL &&
                    (tsec->sh_flags & ELFO_SHF_WRITE) == 0ULL) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Reloc #%u targets non-writable executable section %.28s (TEXTREL)",
                             r->index, tsec->name[0] ? tsec->name : "<sec>");
                    audit_push(rep, cfg, "AUD-REL-TEXTREL", ELFO_AUDIT_CAT_RELOC,
                               ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_RELOC,
                               (int32_t)r->index, (int32_t)r->target_shndx, r->r_offset,
                               "Relocation targets read-only code section",
                               msg,
                               "Rebuild with -fPIC/-fPIE so relocations only target writable GOT/data.");
                }
                if ((tsec->sh_flags & ELFO_SHF_ALLOC) != 0ULL && tsec->sh_size > 0ULL) {
                    uint64_t tend = 0ULL;
                    if (elfo_checked_add_u64(tsec->sh_addr, tsec->sh_size, &tend) &&
                        (r->r_offset < tsec->sh_addr || r->r_offset >= tend)) {
                        char msg[160];
                        snprintf(msg, sizeof(msg),
                                 "Reloc #%u r_offset=0x%llx outside %.24s [0x%llx..0x%llx)",
                                 r->index, (unsigned long long)r->r_offset,
                                 tsec->name[0] ? tsec->name : "<sec>",
                                 (unsigned long long)tsec->sh_addr,
                                 (unsigned long long)tend);
                        audit_push(rep, cfg, "AUD-REL-OFFSET-OOB", ELFO_AUDIT_CAT_RELOC,
                                   ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_RELOC,
                                   (int32_t)r->index, (int32_t)r->target_shndx, r->r_offset,
                                   "Dynamic relocation offset out of section bounds",
                                   msg,
                                   "Ensure dynamic relocation r_offset lies within its sh_info target section.");
                    }
                }
            }

            if (in->prog_summary && in->prog_summary->load_count > 0u) {
                bool load_writable = false;
                if (!va_in_any_load(in->phdrs, in->phdr_count, r->r_offset, &load_writable)) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Reloc #%u r_offset=0x%llx falls outside all PT_LOAD segments",
                             r->index, (unsigned long long)r->r_offset);
                    audit_push(rep, cfg, "AUD-REL-OFFSET-OOB", ELFO_AUDIT_CAT_RELOC,
                               ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_RELOC,
                               (int32_t)r->index, (int32_t)r->section_index, r->r_offset,
                               "Relocation offset outside PT_LOAD",
                               msg,
                               "Check dynamic relocation table; r_offset must target mapped segment memory.");
                } else if (!load_writable && !rep->has_textrel) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Reloc #%u writes to non-writable PT_LOAD at 0x%llx (implicit TEXTREL)",
                             r->index, (unsigned long long)r->r_offset);
                    audit_push(rep, cfg, "AUD-REL-TEXTREL", ELFO_AUDIT_CAT_RELOC,
                               ELFO_AUDIT_SEV_HIGH, ELFO_AUDIT_OBJ_RELOC,
                               (int32_t)r->index, (int32_t)r->section_index, r->r_offset,
                               "Relocation targets non-writable PT_LOAD",
                               msg,
                               "Recompile objects with -fPIC/-fPIE to remove relocations against RO/RX segments.");
                }
            }
        } else if (is_rel) {
            /* Note: ET_REL OOB offset already surfaced via parse_findings if present; avoid duplicate */
            (void)is_rel;
        }
    }

    if (is_exec_or_dyn && rep->has_dynamic && saw_got_or_plt_reloc && !rep->has_bind_now) {
        ElfoAuditSeverity bsev = rep->has_gnu_relro ? ELFO_AUDIT_SEV_LOW : ELFO_AUDIT_SEV_MED;
        audit_push(rep, cfg, "AUD-REL-NO-BIND-NOW", ELFO_AUDIT_CAT_RELOC,
                   bsev, ELFO_AUDIT_OBJ_HEADER, -1, -1, 0ULL,
                   "Missing BIND_NOW (Partial RELRO / lazy GOT)",
                   "Binary has GLOB_DAT/JUMP_SLOT relocations without BIND_NOW; GOT stays writable.",
                   "Relink with -Wl,-z,relro,-z,now to enable eager binding and read-only GOT.");
    }
}

ElfoStatus elfo_run_security_audit(const ElfoAuditInput *input,
                                   const ElfoAuditConfig *cfg,
                                   ElfoAuditReport *out_report,
                                   ElfoAuditFinding *storage,
                                   size_t storage_capacity) {
    if (!input || !out_report || (!storage && storage_capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }

    ElfoAuditConfig default_cfg;
    if (!cfg) {
        elfo_audit_config_init(&default_cfg);
        cfg = &default_cfg;
    }

    memset(out_report, 0, sizeof(*out_report));
    out_report->items = storage;
    out_report->capacity = storage ? storage_capacity : 0u;

    bool has_df1_pie = false;
    if (input->header_decoded) {
        if (input->prog_summary) {
            out_report->has_dynamic = input->prog_summary->has_dynamic;
            out_report->has_gnu_stack = input->prog_summary->has_gnu_stack;
            out_report->gnu_stack_exec = input->prog_summary->gnu_stack_exec;
            out_report->has_gnu_relro = input->prog_summary->has_gnu_relro;
        }
        probe_dynamic_flags(input, out_report, &has_df1_pie);
        out_report->is_pie_or_dyn = (input->hdr->e_type == ELFO_ET_DYN) || has_df1_pie;
    }

    audit_header_consistency(input, cfg, out_report);
    audit_segments(input, cfg, out_report);
    audit_sections(input, cfg, out_report);
    audit_symbols(input, cfg, out_report);
    audit_relocations(input, cfg, out_report);

    bool fail_triggered = (input->parse_status != ELFO_OK);
    for (int s = (int)cfg->fail_threshold; s <= (int)ELFO_AUDIT_SEV_CRIT; s++) {
        if (out_report->counts[s] > 0u) {
            fail_triggered = true;
            break;
        }
    }

    if (fail_triggered) {
        out_report->verdict = ELFO_AUDIT_VERDICT_FAIL;
    } else if (out_report->counts[ELFO_AUDIT_SEV_LOW] > 0u ||
               out_report->counts[ELFO_AUDIT_SEV_MED] > 0u ||
               out_report->counts[ELFO_AUDIT_SEV_HIGH] > 0u ||
               out_report->counts[ELFO_AUDIT_SEV_CRIT] > 0u) {
        out_report->verdict = ELFO_AUDIT_VERDICT_WARN;
    } else {
        out_report->verdict = ELFO_AUDIT_VERDICT_PASS;
    }

    return ELFO_OK;
}
