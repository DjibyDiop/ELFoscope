#ifndef ELFO_TUI_H
#define ELFO_TUI_H

#include "elfoscope.h"
#include "elfo_term.h"

#define ELFO_TUI_MIN_COLS         64
#define ELFO_TUI_MIN_ROWS         18
#define ELFO_TUI_MAX_PATH_LEN     260u
#define ELFO_TUI_FINDINGS_CAP     256u
#define ELFO_TUI_AUDIT_CAP        256u
#define ELFO_TUI_MAX_SHDRS        512u
#define ELFO_TUI_MAX_SYMS         1024u
#define ELFO_TUI_MAX_RELOCS       1024u
#define ELFO_TUI_MAX_FILE_BYTES   (64ULL * 1024ULL * 1024ULL)

typedef enum {
    ELFO_VIEW_HEADER = 0,
    ELFO_VIEW_SEGMENTS = 1,
    ELFO_VIEW_SECTIONS = 2,
    ELFO_VIEW_SYMBOLS = 3,
    ELFO_VIEW_SECURITY = 4,
    ELFO_VIEW_HEX = 5,
    ELFO_VIEW_COUNT = 6
} ElfoTuiView;

typedef enum {
    ELFO_PANE_LEFT = 0,
    ELFO_PANE_RIGHT = 1,
    ELFO_PANE_BOTTOM = 2,
    ELFO_PANE_COUNT = 3
} ElfoTuiPane;

typedef struct {
    char               path[ELFO_TUI_MAX_PATH_LEN];
    uint8_t           *owned_buf;
    size_t             file_size;
    ElfoBuffer         buf;
    ElfoHeader         hdr;
    ElfoPhdr           phdrs[ELFO_MAX_SANE_PHNUM];
    size_t             phdr_count;
    ElfoProgramSummary summary;
    ElfoShdr           shdrs[ELFO_TUI_MAX_SHDRS];
    size_t             shdr_count;
    ElfoSectionSummary sec_summary;
    ElfoSym            syms[ELFO_TUI_MAX_SYMS];
    size_t             sym_count;
    ElfoReloc          relocs[ELFO_TUI_MAX_RELOCS];
    size_t             reloc_count;
    ElfoSymbolSummary  sym_summary;
    ElfoFinding        findings_storage[ELFO_TUI_FINDINGS_CAP];
    ElfoFindingList    findings;
    ElfoAuditFinding   audit_storage[ELFO_TUI_AUDIT_CAP];
    ElfoAuditReport    audit;
    ElfoStatus         status;
    bool               loaded;
    bool               header_decoded;
    char               load_error[160];
} ElfoTuiDocument;

typedef struct {
    int         term_cols;
    int         term_rows;
    int         left_pct;
    int         top_pct;
    ElfoTuiView active_view;
    ElfoTuiPane focused_pane;
    size_t      selected_seg;
    size_t      selected_sec;
    size_t      selected_audit;
    int         sym_filter; /* 0 = all (syms+relocs), 1 = symbols, 2 = relocs */
    int         audit_min_sev; /* 0=INFO+, 1=LOW+, 2=MED+, 3=HIGH+, 4=CRIT */
    size_t      scroll_y[ELFO_VIEW_COUNT];
    uint64_t    hex_offset;
    bool        prompt_open;
    char        prompt_buf[ELFO_TUI_MAX_PATH_LEN];
    size_t      prompt_len;
    bool        show_help;
    bool        running;
    char        status_msg[160];
} ElfoTuiState;

typedef struct {
    int left_w;
    int right_w;
    int top_h;
    int bottom_h;
    bool too_small;
} ElfoTuiLayout;

typedef bool (*ElfoTuiOpenFileFn)(ElfoTuiDocument *doc, const char *path, void *ctx);

/* Document lifecycle backed strictly by existing ELFoscope parser */
void elfo_tui_doc_init(ElfoTuiDocument *doc);
void elfo_tui_doc_free(ElfoTuiDocument *doc);
bool elfo_tui_doc_load_file(ElfoTuiDocument *doc, const char *path, void *unused_ctx);
bool elfo_tui_doc_load_buffer(ElfoTuiDocument *doc,
                              const char *label,
                              const uint8_t *data,
                              size_t size);

/* Pure state, layout, and event controller */
void elfo_tui_state_init(ElfoTuiState *st, int cols, int rows);
void elfo_tui_compute_layout(const ElfoTuiState *st, ElfoTuiLayout *out_layout);
bool elfo_tui_handle_event(ElfoTuiDocument *doc,
                           ElfoTuiState *st,
                           const ElfoInputEvent *ev,
                           ElfoTuiOpenFileFn open_fn,
                           void *open_ctx);

/* Pure Blinkenlights-inspired renderer (renders to caller buffer) */
int elfo_tui_render_frame(const ElfoTuiDocument *doc,
                          const ElfoTuiState *st,
                          char *out_buf,
                          size_t out_cap,
                          size_t *out_len);

/* Interactive TUI entry point (falls back to text output if terminal lacks TTY/VT) */
int elfo_tui_run(const char *initial_path, bool force_text_fallback);

#endif /* ELFO_TUI_H */
