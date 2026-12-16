#include "elfoscope.h"

#include <stdio.h>

ElfoStatus elfo_buf_init(ElfoBuffer *buf, const uint8_t *data, size_t size) {
    if (!buf) {
        return ELFO_ERR_INVALID_ARG;
    }
    if (!data && size > 0u) {
        return ELFO_ERR_INVALID_ARG;
    }
    buf->data = data;
    buf->size = size;
    return ELFO_OK;
}

bool elfo_checked_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (!out) {
        return false;
    }
    if (a > UINT64_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

bool elfo_checked_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (!out) {
        return false;
    }
    if (a == 0ULL || b == 0ULL) {
        *out = 0ULL;
        return true;
    }
    if (a > UINT64_MAX / b) {
        return false;
    }
    *out = a * b;
    return true;
}

bool elfo_range_in_bounds(size_t buf_size, uint64_t offset, uint64_t len) {
    uint64_t end = 0ULL;
    if (!elfo_checked_add_u64(offset, len, &end)) {
        return false;
    }
    return end <= (uint64_t)buf_size;
}

bool elfo_read_u8(const ElfoBuffer *buf, uint64_t offset, uint8_t *out) {
    if (!buf || !buf->data || !out) {
        return false;
    }
    if (!elfo_range_in_bounds(buf->size, offset, 1ULL)) {
        return false;
    }
    *out = buf->data[(size_t)offset];
    return true;
}

bool elfo_read_u16_le(const ElfoBuffer *buf, uint64_t offset, uint16_t *out) {
    if (!buf || !buf->data || !out) {
        return false;
    }
    if (!elfo_range_in_bounds(buf->size, offset, 2ULL)) {
        return false;
    }
    const size_t i = (size_t)offset;
    *out = (uint16_t)((uint16_t)buf->data[i] |
                      ((uint16_t)buf->data[i + 1u] << 8));
    return true;
}

bool elfo_read_u32_le(const ElfoBuffer *buf, uint64_t offset, uint32_t *out) {
    if (!buf || !buf->data || !out) {
        return false;
    }
    if (!elfo_range_in_bounds(buf->size, offset, 4ULL)) {
        return false;
    }
    const size_t i = (size_t)offset;
    *out = (uint32_t)buf->data[i] |
           ((uint32_t)buf->data[i + 1u] << 8) |
           ((uint32_t)buf->data[i + 2u] << 16) |
           ((uint32_t)buf->data[i + 3u] << 24);
    return true;
}

bool elfo_read_u64_le(const ElfoBuffer *buf, uint64_t offset, uint64_t *out) {
    if (!buf || !buf->data || !out) {
        return false;
    }
    if (!elfo_range_in_bounds(buf->size, offset, 8ULL)) {
        return false;
    }
    const size_t i = (size_t)offset;
    uint64_t v = 0ULL;
    for (size_t b = 0u; b < 8u; b++) {
        v |= ((uint64_t)buf->data[i + b]) << (b * 8u);
    }
    *out = v;
    return true;
}

ElfoStatus elfo_file_query_size(const char *path, uint64_t *out_file_size) {
    if (!path || !out_file_size) {
        return ELFO_ERR_INVALID_ARG;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return ELFO_ERR_IO;
    }

    uint8_t scratch[4096];
    uint64_t total = 0ULL;
    for (;;) {
        size_t n = fread(scratch, 1u, sizeof(scratch), fp);
        if (n > 0u) {
            if (!elfo_checked_add_u64(total, (uint64_t)n, &total)) {
                fclose(fp);
                return ELFO_ERR_OVERFLOW;
            }
        }
        if (n < sizeof(scratch)) {
            if (ferror(fp)) {
                fclose(fp);
                return ELFO_ERR_IO;
            }
            break;
        }
    }

    fclose(fp);
    *out_file_size = total;
    return ELFO_OK;
}

ElfoStatus elfo_file_read_bounded(const char *path,
                                  uint8_t *out_buf,
                                  size_t capacity,
                                  size_t *out_size,
                                  uint64_t *out_file_size) {
    if (!path || !out_size || (!out_buf && capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }
    *out_size = 0u;
    if (out_file_size) {
        *out_file_size = 0ULL;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return ELFO_ERR_IO;
    }

    size_t total = 0u;
    while (total < capacity) {
        size_t n = fread(out_buf + total, 1u, capacity - total, fp);
        total += n;
        if (n == 0u) {
            if (ferror(fp)) {
                fclose(fp);
                return ELFO_ERR_IO;
            }
            break;
        }
    }

    uint64_t exact_size = (uint64_t)total;
    int extra = fgetc(fp);
    if (extra != EOF) {
        exact_size++;
        uint8_t drain[4096];
        for (;;) {
            size_t n = fread(drain, 1u, sizeof(drain), fp);
            if (n > 0u && !elfo_checked_add_u64(exact_size, (uint64_t)n, &exact_size)) {
                fclose(fp);
                if (out_file_size) {
                    *out_file_size = UINT64_MAX;
                }
                return ELFO_ERR_OVERFLOW;
            }
            if (n < sizeof(drain)) {
                if (ferror(fp)) {
                    fclose(fp);
                    return ELFO_ERR_IO;
                }
                break;
            }
        }
        fclose(fp);
        if (out_file_size) {
            *out_file_size = exact_size;
        }
        return ELFO_ERR_FILE_TOO_LARGE;
    }

    if (ferror(fp)) {
        fclose(fp);
        return ELFO_ERR_IO;
    }

    fclose(fp);
    *out_size = total;
    if (out_file_size) {
        *out_file_size = exact_size;
    }
    return ELFO_OK;
}
